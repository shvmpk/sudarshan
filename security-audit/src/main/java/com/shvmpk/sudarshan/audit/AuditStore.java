package com.shvmpk.sudarshan.audit;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditSink;

/**
 * Persistent, tenant-aware, tamper-evident audit store contract.
 */
public interface AuditStore extends AuditSink {

	record AuditQuery(Optional<String> tenantId, Optional<AuditCategory> category, Optional<AuditOutcome> outcome,
			Optional<String> actorId, Optional<String> correlationId, Optional<Instant> from, Optional<Instant> to,
			int offset, int limit) {

		public AuditQuery {
			tenantId = tenantId != null ? tenantId : Optional.empty();
			category = category != null ? category : Optional.empty();
			outcome = outcome != null ? outcome : Optional.empty();
			actorId = actorId != null ? actorId : Optional.empty();
			correlationId = correlationId != null ? correlationId : Optional.empty();
			from = from != null ? from : Optional.empty();
			to = to != null ? to : Optional.empty();
			if (offset < 0) {
				throw new IllegalArgumentException("offset must not be negative");
			}
			if (limit < 1 || limit > 1_000) {
				throw new IllegalArgumentException("limit must be between 1 and 1000");
			}
		}

		public static AuditQuery all(int limit) {
			return new AuditQuery(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
					Optional.empty(), Optional.empty(), Optional.empty(), 0, limit);
		}
	}

	record AuditVerificationResult(boolean intact, long checkedCount, Optional<Long> brokenAtSequence,
			Optional<String> brokenEventId) {
	}

	List<AuditEvent> query(AuditQuery query);

	AuditVerificationResult verifyChain();

	long purgeBefore(Instant cutoff);

}
