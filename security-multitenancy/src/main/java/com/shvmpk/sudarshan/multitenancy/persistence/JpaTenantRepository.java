package com.shvmpk.sudarshan.multitenancy.persistence;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantRecord;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * JPA-backed {@link TenantRepository} operating on the isolated {@code sudarshanTenancy}
 * persistence unit.
 */
public final class JpaTenantRepository implements TenantRepository {

	private static final TypeReference<LinkedHashMap<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	private final EntityManagerFactory entityManagerFactory;

	private final TransactionTemplate writeTx;

	private final TransactionTemplate readTx;

	private final JsonMapper jsonMapper;

	public JpaTenantRepository(EntityManagerFactory entityManagerFactory,
			PlatformTransactionManager transactionManager) {
		this.entityManagerFactory = Objects.requireNonNull(entityManagerFactory,
				"entityManagerFactory must not be null");
		Objects.requireNonNull(transactionManager, "transactionManager must not be null");
		this.writeTx = new TransactionTemplate(transactionManager);
		this.writeTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
		this.readTx = new TransactionTemplate(transactionManager);
		this.readTx.setReadOnly(true);
		this.readTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
		this.jsonMapper = JsonMapper.builder().build();
	}

	@Override
	public TenantRecord save(TenantRecord record) {
		Objects.requireNonNull(record, "record must not be null");
		String configJson = this.jsonMapper.writeValueAsString(record.config());
		return execute(this.writeTx, em -> {
			TenantRecordEntity existing = em.find(TenantRecordEntity.class, record.tenantId());
			if (existing == null) {
				TenantRecordEntity entity = new TenantRecordEntity(record.tenantId(), record.displayName(),
						record.status().name(), record.realmName().orElse(null), record.clientId().orElse(null),
						record.idpAlias().orElse(null), record.isolationMode().name(), record.isolationKey(),
						configJson, record.createdAt(), record.updatedAt());
				em.persist(entity);
				em.flush();
				return toModel(entity);
			}
			existing.setDisplayName(record.displayName());
			existing.setStatus(record.status().name());
			existing.setRealmName(record.realmName().orElse(null));
			existing.setClientId(record.clientId().orElse(null));
			existing.setIdpAlias(record.idpAlias().orElse(null));
			existing.setConfigJson(configJson);
			existing.setUpdatedAt(record.updatedAt());
			em.merge(existing);
			em.flush();
			return toModel(existing);
		});
	}

	@Override
	public Optional<TenantRecord> findById(String tenantId) {
		Objects.requireNonNull(tenantId, "tenantId must not be null");
		return execute(this.readTx,
				em -> Optional.ofNullable(em.find(TenantRecordEntity.class, tenantId)).map(this::toModel));
	}

	@Override
	public List<TenantRecord> findAll() {
		return execute(this.readTx,
				em -> em
					.createQuery("SELECT t FROM TenantRecordEntity t ORDER BY t.tenantId ASC", TenantRecordEntity.class)
					.getResultList()
					.stream()
					.map(this::toModel)
					.toList());
	}

	@Override
	public boolean delete(String tenantId) {
		Objects.requireNonNull(tenantId, "tenantId must not be null");
		return execute(this.writeTx, em -> {
			TenantRecordEntity existing = em.find(TenantRecordEntity.class, tenantId);
			if (existing == null) {
				return false;
			}
			em.remove(existing);
			em.flush();
			return true;
		});
	}

	private TenantRecord toModel(TenantRecordEntity entity) {
		Map<String, Object> config = this.jsonMapper.readValue(entity.getConfigJson(), MAP_TYPE);
		return new TenantRecord(entity.getTenantId(), entity.getDisplayName(), TenantStatus.valueOf(entity.getStatus()),
				Optional.ofNullable(entity.getRealmName()), Optional.ofNullable(entity.getClientId()),
				Optional.ofNullable(entity.getIdpAlias()), TenantIsolationMode.valueOf(entity.getIsolationMode()),
				entity.getIsolationKey(), (config != null) ? config : Map.of(), entity.getCreatedAt(),
				entity.getUpdatedAt());
	}

	private <T> T execute(TransactionTemplate template, EntityCallback<T> callback) {
		try {
			return template.execute(status -> {
				EntityManager em = EntityManagerFactoryUtils.getTransactionalEntityManager(this.entityManagerFactory);
				if (em == null) {
					throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
				}
				return callback.apply(em);
			});
		}
		catch (SudarshanException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw new SudarshanException(SecurityErrorCode.INTERNAL_ERROR, failure);
		}
	}

	@FunctionalInterface
	private interface EntityCallback<T> {

		T apply(EntityManager em);

	}

}
