package com.shvmpk.sudarshan.policy.persistence;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.policy.PolicyLifecycleException;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.shvmpk.sudarshan.policy.PolicyValidationException;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * JPA-backed, PostgreSQL-ready {@link PolicyStorage} implementation.
 *
 * <p>
 * Uses row-level {@link LockModeType#PESSIMISTIC_WRITE} locking on
 * {@code sudarshan_policies} so monotonic versioning, activation, deactivation, and
 * rollback remain strictly atomic under concurrency. Policy scope is immutable across
 * versions. When a tenant accessor is supplied, cross-tenant reads and mutations are
 * rejected fail closed.
 * </p>
 */
public final class JpaPolicyStorage implements PolicyStorage {

	private final EntityManagerFactory entityManagerFactory;

	private final TransactionTemplate writeTransaction;

	private final TransactionTemplate readTransaction;

	private final Clock clock;

	private final PolicySpecificationJsonCodec codec;

	private final Supplier<Optional<String>> activeTenantSupplier;

	/**
	 * Creates storage without an ambient tenant filter (for global or explicit scope
	 * callers).
	 * @param entityManagerFactory isolated policy entity manager factory
	 * @param transactionManager transaction manager bound to that factory
	 * @param clock UTC clock for timestamps
	 */
	public JpaPolicyStorage(EntityManagerFactory entityManagerFactory, PlatformTransactionManager transactionManager,
			Clock clock) {
		this(entityManagerFactory, transactionManager, clock, Optional::empty);
	}

	/**
	 * Creates tenant-aware policy storage.
	 * @param entityManagerFactory isolated policy entity manager factory
	 * @param transactionManager transaction manager bound to that factory
	 * @param clock UTC clock for timestamps
	 * @param activeTenantSupplier supplies the currently validated tenant ID when
	 * multi-tenancy is active; empty means no ambient tenant restriction
	 */
	public JpaPolicyStorage(EntityManagerFactory entityManagerFactory, PlatformTransactionManager transactionManager,
			Clock clock, Supplier<Optional<String>> activeTenantSupplier) {
		this.entityManagerFactory = Objects.requireNonNull(entityManagerFactory,
				"entityManagerFactory must not be null");
		Objects.requireNonNull(transactionManager, "transactionManager must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.activeTenantSupplier = Objects.requireNonNull(activeTenantSupplier,
				"activeTenantSupplier must not be null");
		this.codec = new PolicySpecificationJsonCodec();
		this.writeTransaction = new TransactionTemplate(transactionManager);
		this.writeTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
		this.readTransaction = new TransactionTemplate(transactionManager);
		this.readTransaction.setReadOnly(true);
		this.readTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
	}

	@Override
	public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
		Objects.requireNonNull(definition, "definition must not be null");
		String specJson = this.codec.encode(definition.specification());
		enforceWriteTenant(definition.scope());
		return execute(this.writeTransaction, em -> {
			Instant now = requiredInstant();
			String policyId = definition.policyId();
			String tenantId = definition.scope().tenantId().orElse(null);
			String appId = definition.scope().applicationId().orElse(null);
			PolicyRecordEntity head = em.find(PolicyRecordEntity.class, policyId, LockModeType.PESSIMISTIC_WRITE);
			long nextVersion;
			if (head == null) {
				nextVersion = 1L;
				head = new PolicyRecordEntity(policyId, tenantId, appId, makeActive ? nextVersion : null, nextVersion,
						now);
				em.persist(head);
			}
			else {
				PolicyScope existingScope = scopeOf(head.getTenantId(), head.getApplicationId());
				enforceWriteTenant(existingScope);
				if (!existingScope.equals(definition.scope())) {
					throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
							"policy scope cannot be changed across versions");
				}
				nextVersion = head.getLatestVersion() + 1L;
				if (makeActive) {
					deactivateAllVersions(em, policyId);
					head.setActiveVersion(nextVersion);
				}
				head.setLatestVersion(nextVersion);
				head.setUpdatedAt(now);
				em.merge(head);
			}
			em.flush();
			PolicyVersionEntity entity = new PolicyVersionEntity(policyId, nextVersion, definition.name(), tenantId,
					appId, definition.priority(), definition.effect().name(), specJson, makeActive, now);
			em.persist(entity);
			em.flush();
			return toModel(entity);
		});
	}

	@Override
	public Optional<PolicyVersion> findActive(String policyId) {
		String id = requirePolicyId(policyId);
		return execute(this.readTransaction, em -> {
			List<PolicyVersionEntity> rows = em
				.createQuery("SELECT v FROM PolicyVersionEntity v WHERE v.policyId = :policyId AND v.active = true",
						PolicyVersionEntity.class)
				.setParameter("policyId", id)
				.setMaxResults(2)
				.getResultList();
			if (rows.isEmpty()) {
				return Optional.empty();
			}
			if (rows.size() > 1) {
				throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_STORAGE_FAILED,
						"multiple active policy versions detected");
			}
			PolicyVersionEntity row = rows.get(0);
			if (!canReadTenant(scopeOf(row.getTenantId(), row.getApplicationId()))) {
				return Optional.empty();
			}
			return Optional.of(toModel(row));
		});
	}

	@Override
	public Optional<PolicyVersion> findVersion(String policyId, long version) {
		String id = requirePolicyId(policyId);
		if (version < 1) {
			return Optional.empty();
		}
		return execute(this.readTransaction, em -> {
			List<PolicyVersionEntity> rows = em
				.createQuery(
						"SELECT v FROM PolicyVersionEntity v WHERE v.policyId = :policyId AND v.version = :version",
						PolicyVersionEntity.class)
				.setParameter("policyId", id)
				.setParameter("version", version)
				.setMaxResults(1)
				.getResultList();
			if (rows.isEmpty()) {
				return Optional.empty();
			}
			PolicyVersionEntity row = rows.get(0);
			if (!canReadTenant(scopeOf(row.getTenantId(), row.getApplicationId()))) {
				return Optional.empty();
			}
			return Optional.of(toModel(row));
		});
	}

	@Override
	public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
		Objects.requireNonNull(scope, "scope must not be null");
		if (!canReadTenant(scope)) {
			return List.of();
		}
		return execute(this.readTransaction, em -> {
			String tenantId = scope.tenantId().orElse(null);
			String appId = scope.applicationId().orElse(null);
			StringBuilder jpql = new StringBuilder("SELECT v FROM PolicyVersionEntity v WHERE v.active = true");
			jpql.append(tenantId == null ? " AND v.tenantId IS NULL" : " AND v.tenantId = :tenantId");
			jpql.append(appId == null ? " AND v.applicationId IS NULL" : " AND v.applicationId = :appId");
			jpql.append(" ORDER BY v.policyId ASC");
			TypedQuery<PolicyVersionEntity> query = em.createQuery(jpql.toString(), PolicyVersionEntity.class);
			if (tenantId != null) {
				query.setParameter("tenantId", tenantId);
			}
			if (appId != null) {
				query.setParameter("appId", appId);
			}
			return query.getResultList().stream().map(this::toModel).toList();
		});
	}

	@Override
	public List<PolicyVersion> findHistory(String policyId) {
		String id = requirePolicyId(policyId);
		return execute(this.readTransaction, em -> {
			List<PolicyVersionEntity> rows = em
				.createQuery("SELECT v FROM PolicyVersionEntity v WHERE v.policyId = :policyId ORDER BY v.version ASC",
						PolicyVersionEntity.class)
				.setParameter("policyId", id)
				.getResultList();
			if (rows.isEmpty()) {
				return List.of();
			}
			PolicyVersionEntity first = rows.get(0);
			if (!canReadTenant(scopeOf(first.getTenantId(), first.getApplicationId()))) {
				return List.of();
			}
			return rows.stream().map(this::toModel).toList();
		});
	}

	@Override
	public Optional<PolicyVersion> activate(String policyId, long version) {
		String id = requirePolicyId(policyId);
		if (version < 1) {
			return Optional.empty();
		}
		return execute(this.writeTransaction, em -> {
			PolicyRecordEntity head = em.find(PolicyRecordEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
			if (head == null) {
				return Optional.empty();
			}
			enforceWriteTenant(scopeOf(head.getTenantId(), head.getApplicationId()));
			List<PolicyVersionEntity> targets = em
				.createQuery(
						"SELECT v FROM PolicyVersionEntity v WHERE v.policyId = :policyId AND v.version = :version",
						PolicyVersionEntity.class)
				.setParameter("policyId", id)
				.setParameter("version", version)
				.setMaxResults(1)
				.getResultList();
			if (targets.isEmpty()) {
				return Optional.empty();
			}
			deactivateAllVersions(em, id);
			em.flush();
			PolicyVersionEntity target = targets.get(0);
			target.setActive(true);
			em.merge(target);
			head.setActiveVersion(version);
			head.setUpdatedAt(requiredInstant());
			em.merge(head);
			em.flush();
			return Optional.of(toModel(target));
		});
	}

	@Override
	public boolean deactivate(String policyId) {
		String id = requirePolicyId(policyId);
		return execute(this.writeTransaction, em -> {
			PolicyRecordEntity head = em.find(PolicyRecordEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
			if (head == null) {
				return false;
			}
			enforceWriteTenant(scopeOf(head.getTenantId(), head.getApplicationId()));
			int updated = deactivateAllVersions(em, id);
			if (updated == 0 && head.getActiveVersion() == null) {
				return false;
			}
			head.setActiveVersion(null);
			head.setUpdatedAt(requiredInstant());
			em.merge(head);
			em.flush();
			return updated > 0;
		});
	}

	@Override
	public boolean delete(String policyId) {
		String id = requirePolicyId(policyId);
		return execute(this.writeTransaction, em -> {
			PolicyRecordEntity head = em.find(PolicyRecordEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
			if (head == null) {
				return false;
			}
			enforceWriteTenant(scopeOf(head.getTenantId(), head.getApplicationId()));
			em.createQuery("DELETE FROM PolicyVersionEntity v WHERE v.policyId = :policyId")
				.setParameter("policyId", id)
				.executeUpdate();
			em.remove(head);
			em.flush();
			return true;
		});
	}

	private int deactivateAllVersions(EntityManager em, String policyId) {
		return em.createQuery(
				"UPDATE PolicyVersionEntity v SET v.active = false WHERE v.policyId = :policyId AND v.active = true")
			.setParameter("policyId", policyId)
			.executeUpdate();
	}

	private PolicyVersion toModel(PolicyVersionEntity entity) {
		PolicyScope scope = scopeOf(entity.getTenantId(), entity.getApplicationId());
		PolicyEffect effect = PolicyEffect.valueOf(entity.getEffect());
		PolicyDefinition definition = new PolicyDefinition(entity.getPolicyId(), entity.getName(), scope,
				entity.getPriority(), effect, this.codec.decode(entity.getSpecificationJson()));
		return new PolicyVersion(definition, entity.getVersion(), entity.isActive(), entity.getCreatedAt());
	}

	private boolean canReadTenant(PolicyScope scope) {
		Optional<String> ambient = resolveAmbientTenant();
		if (ambient.isEmpty()) {
			return true;
		}
		// Ambient tenant can read global policies and its own tenant policies only.
		return scope.tenantId().isEmpty() || scope.tenantId().get().equals(ambient.get());
	}

	private void enforceWriteTenant(PolicyScope scope) {
		Optional<String> ambient = resolveAmbientTenant();
		if (ambient.isEmpty()) {
			return;
		}
		if (scope.tenantId().isEmpty() || !scope.tenantId().get().equals(ambient.get())) {
			throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_DENIED,
					"cross-tenant policy modification denied");
		}
	}

	private Optional<String> resolveAmbientTenant() {
		Optional<String> value = this.activeTenantSupplier.get();
		return (value == null) ? Optional.empty() : value;
	}

	private <T> T execute(TransactionTemplate template, EntityManagerCallback<T> callback) {
		try {
			return template.execute(status -> {
				EntityManager em = EntityManagerFactoryUtils.getTransactionalEntityManager(this.entityManagerFactory);
				if (em == null) {
					throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_STORAGE_FAILED,
							"policy entity manager unavailable");
				}
				return callback.doInEntityManager(em);
			});
		}
		catch (PolicyValidationException | PolicyLifecycleException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_STORAGE_FAILED,
					"policy storage operation failed");
		}
	}

	private Instant requiredInstant() {
		return Objects.requireNonNull(this.clock.instant(), "clock instant must not be null");
	}

	private static PolicyScope scopeOf(String tenantId, String appId) {
		return new PolicyScope(Optional.ofNullable(tenantId), Optional.ofNullable(appId));
	}

	private static String requirePolicyId(String policyId) {
		return ImmutableData.requireText(policyId, "policyId", 255);
	}

	@FunctionalInterface
	private interface EntityManagerCallback<T> {

		T doInEntityManager(EntityManager em);

	}

}
