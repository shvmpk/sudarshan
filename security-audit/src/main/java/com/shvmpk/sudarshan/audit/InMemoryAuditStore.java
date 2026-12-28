package com.shvmpk.sudarshan.audit;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.context.CorrelationId;

import tools.jackson.databind.json.JsonMapper;

/**
 * Thread-safe in-memory hash-chained {@link AuditStore} for non-JPA setups and testing.
 */
public final class InMemoryAuditStore implements AuditStore {

	private final AuditRedactor redactor = new AuditRedactor();

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	private final List<StoredRecord> records = new ArrayList<>();

	private long lastSequence = 0L;

	private String lastHash = AuditHashChain.GENESIS_HASH;

	@Override
	public synchronized void write(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(Objects.requireNonNull(event, "event must not be null"));
		long sequence = this.lastSequence + 1L;
		String metadataJson = this.jsonMapper.writeValueAsString(safe.metadata());
		String recordHash = AuditHashChain.computeHash(sequence, safe.eventId(), safe.timestamp(),
				safe.actorId().orElse(null), safe.target().orElse(null), safe.tenantId().orElse(null),
				safe.applicationId().orElse(null), safe.category().name(), safe.action(), safe.outcome().name(),
				safe.sourceIp().orElse(null), safe.correlationId().map(CorrelationId::value).orElse(null), metadataJson,
				this.lastHash);
		this.records.add(new StoredRecord(sequence, safe, metadataJson, this.lastHash, recordHash));
		this.lastSequence = sequence;
		this.lastHash = recordHash;
	}

	@Override
	public synchronized List<AuditEvent> query(AuditQuery query) {
		Objects.requireNonNull(query, "query must not be null");
		return this.records.stream()
			.map(StoredRecord::event)
			.filter(e -> query.tenantId().map(t -> e.tenantId().equals(Optional.of(t))).orElse(true))
			.filter(e -> query.category().map(c -> e.category() == c).orElse(true))
			.filter(e -> query.outcome().map(o -> e.outcome() == o).orElse(true))
			.filter(e -> query.actorId().map(a -> e.actorId().equals(Optional.of(a))).orElse(true))
			.filter(e -> query.correlationId()
				.map(c -> e.correlationId().map(CorrelationId::value).equals(Optional.of(c)))
				.orElse(true))
			.filter(e -> query.from().map(f -> !e.timestamp().isBefore(f)).orElse(true))
			.filter(e -> query.to().map(t -> !e.timestamp().isAfter(t)).orElse(true))
			.skip(query.offset())
			.limit(query.limit())
			.toList();
	}

	@Override
	public synchronized AuditVerificationResult verifyChain() {
		String expectedPrevious = AuditHashChain.GENESIS_HASH;
		long checked = 0L;
		for (StoredRecord record : this.records) {
			AuditEvent e = record.event();
			String computed = AuditHashChain.computeHash(record.sequence(), e.eventId(), e.timestamp(),
					e.actorId().orElse(null), e.target().orElse(null), e.tenantId().orElse(null),
					e.applicationId().orElse(null), e.category().name(), e.action(), e.outcome().name(),
					e.sourceIp().orElse(null), e.correlationId().map(CorrelationId::value).orElse(null),
					record.metadataJson(), record.previousHash());
			if (!expectedPrevious.equals(record.previousHash()) || !computed.equals(record.recordHash())) {
				return new AuditVerificationResult(false, checked + 1L, Optional.of(record.sequence()),
						Optional.of(e.eventId()));
			}
			expectedPrevious = record.recordHash();
			checked++;
		}
		return new AuditVerificationResult(true, checked, Optional.empty(), Optional.empty());
	}

	@Override
	public synchronized long purgeBefore(Instant cutoff) {
		Objects.requireNonNull(cutoff, "cutoff must not be null");
		long removed = 0L;
		Iterator<StoredRecord> iterator = this.records.iterator();
		while (iterator.hasNext()) {
			if (iterator.next().event().timestamp().isBefore(cutoff)) {
				iterator.remove();
				removed++;
			}
		}
		return removed;
	}

	private record StoredRecord(long sequence, AuditEvent event, String metadataJson, String previousHash,
			String recordHash) {
	}

}
