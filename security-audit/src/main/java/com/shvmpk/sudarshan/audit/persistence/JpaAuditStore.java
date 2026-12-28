package com.shvmpk.sudarshan.audit.persistence;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.audit.AuditHashChain;
import com.shvmpk.sudarshan.audit.AuditRedactor;
import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Append-only, PostgreSQL-ready, hash-chained {@link AuditStore}.
 *
 * <p>
 * Uses pessimistic locking on {@code sudarshan_audit_chain_head} so concurrent writers
 * produce a single linear, tamper-evident SHA-256 chain. Timestamps are truncated to
 * microseconds to match PostgreSQL {@code TIMESTAMPTZ} precision identically during hash
 * verification.
 * </p>
 */
public final class JpaAuditStore implements AuditStore {

	private static final TypeReference<LinkedHashMap<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	private final EntityManagerFactory entityManagerFactory;

	private final TransactionTemplate writeTx;

	private final TransactionTemplate readTx;

	private final AuditRedactor redactor = new AuditRedactor();

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public JpaAuditStore(EntityManagerFactory entityManagerFactory, PlatformTransactionManager transactionManager) {
		this.entityManagerFactory = Objects.requireNonNull(entityManagerFactory,
				"entityManagerFactory must not be null");
		Objects.requireNonNull(transactionManager, "transactionManager must not be null");
		this.writeTx = new TransactionTemplate(transactionManager);
		this.writeTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
		this.readTx = new TransactionTemplate(transactionManager);
		this.readTx.setReadOnly(true);
		this.readTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
	}

	@Override
	public void write(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(Objects.requireNonNull(event, "event must not be null"));
		// Truncate to microsecond precision so hash input matches PostgreSQL TIMESTAMPTZ
		// round-trip.
		Instant occurredAt = safe.timestamp().truncatedTo(ChronoUnit.MICROS);
		String metadataJson = this.jsonMapper.writeValueAsString(safe.metadata());
		execute(this.writeTx, em -> {
			AuditChainHeadEntity head = em.find(AuditChainHeadEntity.class, AuditChainHeadEntity.DEFAULT_CHAIN_ID,
					LockModeType.PESSIMISTIC_WRITE);
			if (head == null) {
				head = new AuditChainHeadEntity(AuditChainHeadEntity.DEFAULT_CHAIN_ID, 0L, AuditHashChain.GENESIS_HASH,
						occurredAt);
				em.persist(head);
			}
			long nextSeq = head.getLastSequence() + 1L;
			String previousHash = head.getLastHash();
			String recordHash = AuditHashChain.computeHash(nextSeq, safe.eventId(), occurredAt,
					safe.actorId().orElse(null), safe.target().orElse(null), safe.tenantId().orElse(null),
					safe.applicationId().orElse(null), safe.category().name(), safe.action(), safe.outcome().name(),
					safe.sourceIp().orElse(null), safe.correlationId().map(CorrelationId::value).orElse(null),
					metadataJson, previousHash);
			AuditEventEntity entity = new AuditEventEntity(safe.eventId(), nextSeq, occurredAt,
					safe.actorId().orElse(null), safe.target().orElse(null), safe.tenantId().orElse(null),
					safe.applicationId().orElse(null), safe.category().name(), safe.action(), safe.outcome().name(),
					safe.sourceIp().orElse(null), safe.correlationId().map(CorrelationId::value).orElse(null),
					metadataJson, previousHash, recordHash);
			em.persist(entity);
			head.setLastSequence(nextSeq);
			head.setLastHash(recordHash);
			head.setUpdatedAt(occurredAt);
			em.merge(head);
			em.flush();
			return null;
		});
	}

	@Override
	public List<AuditEvent> query(AuditQuery query) {
		Objects.requireNonNull(query, "query must not be null");
		return execute(this.readTx, em -> {
			StringBuilder jpql = new StringBuilder("SELECT e FROM AuditEventEntity e WHERE 1=1");
			Map<String, Object> params = new LinkedHashMap<>();
			query.tenantId().ifPresent(v -> {
				jpql.append(" AND e.tenantId = :tenantId");
				params.put("tenantId", v);
			});
			query.category().ifPresent(v -> {
				jpql.append(" AND e.category = :category");
				params.put("category", v.name());
			});
			query.outcome().ifPresent(v -> {
				jpql.append(" AND e.outcome = :outcome");
				params.put("outcome", v.name());
			});
			query.actorId().ifPresent(v -> {
				jpql.append(" AND e.actorId = :actorId");
				params.put("actorId", v);
			});
			query.correlationId().ifPresent(v -> {
				jpql.append(" AND e.correlationId = :correlationId");
				params.put("correlationId", v);
			});
			query.from().ifPresent(v -> {
				jpql.append(" AND e.occurredAt >= :from");
				params.put("from", v);
			});
			query.to().ifPresent(v -> {
				jpql.append(" AND e.occurredAt <= :to");
				params.put("to", v);
			});
			jpql.append(" ORDER BY e.chainSequence DESC");
			TypedQuery<AuditEventEntity> typed = em.createQuery(jpql.toString(), AuditEventEntity.class);
			params.forEach(typed::setParameter);
			typed.setFirstResult(query.offset());
			typed.setMaxResults(query.limit());
			return typed.getResultList().stream().map(this::toModel).toList();
		});
	}

	@Override
	public AuditVerificationResult verifyChain() {
		return execute(this.readTx, em -> {
			List<AuditEventEntity> rows = em
				.createQuery("SELECT e FROM AuditEventEntity e ORDER BY e.chainSequence ASC", AuditEventEntity.class)
				.getResultList();
			if (rows.isEmpty()) {
				return new AuditVerificationResult(true, 0L, Optional.empty(), Optional.empty());
			}
			// Start verification from the first retained record's previous hash so
			// retention
			// purges of oldest entries keep the retained suffix verifiable; any internal
			// gap,
			// modification, or deletion inside the retained window breaks the chain
			// immediately.
			String expectedPrevious = (rows.get(0).getChainSequence() == 1L) ? AuditHashChain.GENESIS_HASH
					: rows.get(0).getPreviousHash();
			long expectedSequence = rows.get(0).getChainSequence();
			long checked = 0L;
			for (AuditEventEntity row : rows) {
				if (row.getChainSequence() != expectedSequence) {
					return new AuditVerificationResult(false, checked + 1L, Optional.of(row.getChainSequence()),
							Optional.of(row.getEventId()));
				}
				Instant occurredAt = row.getOccurredAt().truncatedTo(ChronoUnit.MICROS);
				String computed = AuditHashChain.computeHash(row.getChainSequence(), row.getEventId(), occurredAt,
						row.getActorId(), row.getTarget(), row.getTenantId(), row.getApplicationId(), row.getCategory(),
						row.getAction(), row.getOutcome(), row.getSourceIp(), row.getCorrelationId(),
						row.getMetadataJson(), row.getPreviousHash());
				if (!expectedPrevious.equals(row.getPreviousHash()) || !computed.equals(row.getRecordHash())) {
					return new AuditVerificationResult(false, checked + 1L, Optional.of(row.getChainSequence()),
							Optional.of(row.getEventId()));
				}
				expectedPrevious = row.getRecordHash();
				expectedSequence++;
				checked++;
			}
			return new AuditVerificationResult(true, checked, Optional.empty(), Optional.empty());
		});
	}

	@Override
	public long purgeBefore(Instant cutoff) {
		Objects.requireNonNull(cutoff, "cutoff must not be null");
		return execute(this.writeTx,
				em -> (long) em.createQuery("DELETE FROM AuditEventEntity e WHERE e.occurredAt < :cutoff")
					.setParameter("cutoff", cutoff)
					.executeUpdate());
	}

	private AuditEvent toModel(AuditEventEntity row) {
		Map<String, Object> metadata = this.jsonMapper.readValue(row.getMetadataJson(), MAP_TYPE);
		AuditEvent.Builder builder = AuditEvent
			.builder(AuditCategory.valueOf(row.getCategory()), row.getAction(), AuditOutcome.valueOf(row.getOutcome()))
			.eventId(row.getEventId())
			.timestamp(row.getOccurredAt())
			.metadata((metadata != null) ? metadata : Map.of());
		if (row.getActorId() != null) {
			builder.actorId(row.getActorId());
		}
		if (row.getTarget() != null) {
			builder.target(row.getTarget());
		}
		if (row.getTenantId() != null) {
			builder.tenantId(row.getTenantId());
		}
		if (row.getApplicationId() != null) {
			builder.applicationId(row.getApplicationId());
		}
		if (row.getSourceIp() != null) {
			builder.sourceIp(row.getSourceIp());
		}
		if (row.getCorrelationId() != null) {
			builder.correlationId(new CorrelationId(row.getCorrelationId()));
		}
		return builder.build();
	}

	private <T> T execute(TransactionTemplate template, EntityCallback<T> callback) {
		try {
			return template.execute(status -> {
				EntityManager em = EntityManagerFactoryUtils.getTransactionalEntityManager(this.entityManagerFactory);
				if (em == null) {
					throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
				}
				return callback.apply(em);
			});
		}
		catch (SudarshanException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
		}
	}

	@FunctionalInterface
	private interface EntityCallback<T> {

		T apply(EntityManager em);

	}

}
