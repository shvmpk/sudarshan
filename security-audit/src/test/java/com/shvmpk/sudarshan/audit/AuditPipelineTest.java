package com.shvmpk.sudarshan.audit;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditPipelineTest {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	@Test
	void redactorScrubsSensitiveKeysBearerAndJwtPatterns() {
		AuditRedactor redactor = new AuditRedactor();
		String fakeJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIzNDU";
		AuditEvent raw = AuditEvent
			.builder(AuditCategory.AUTHENTICATION, "LOGIN Bearer " + fakeJwt, AuditOutcome.FAILURE)
			.actorId("alice")
			.target("header=" + fakeJwt)
			.metadata(Map.of("password", "hunter2", "clientSecret", "sec-123", "note", "Bearer abc.def.ghi", "safe",
					"ok"))
			.build();
		AuditEvent safe = redactor.redact(raw);
		assertEquals("<redacted>", safe.metadata().get("password"));
		assertEquals("<redacted>", safe.metadata().get("clientSecret"));
		assertEquals("Bearer <redacted>", safe.metadata().get("note"));
		assertEquals("ok", safe.metadata().get("safe"));
		assertFalse(safe.action().contains(fakeJwt));
		assertFalse(safe.target().orElse("").contains(fakeJwt));

		String json = new StructuredAuditLogger(redactor).toJson(raw);
		assertFalse(json.contains("hunter2"));
		assertFalse(json.contains("sec-123"));
		assertFalse(json.contains(fakeJwt));
		assertTrue(json.contains("\"eventId\""));
	}

	@Test
	void reliablePublisherHandlesRetriesFallbackQueueSaturationAndRequiredFailClosed() throws Exception {
		AtomicInteger auditFailures = new AtomicInteger();
		SecurityMetrics metrics = new SecurityMetrics() {
			@Override
			public void recordAuthenticationSuccess(String provider) {
			}

			@Override
			public void recordAuthenticationFailure(String provider, String reason) {
			}

			@Override
			public void recordAuthorizationDenied(String reason) {
			}

			@Override
			public void recordPolicyEvaluation(String provider, String outcome, Duration latency) {
			}

			@Override
			public void recordAuditFailure(String stage) {
				auditFailures.incrementAndGet();
			}

			@Override
			public void recordRequestLatency(String outcome, Duration latency) {
			}
		};

		// Required write fails closed when sink fails after retries
		AtomicInteger attempts = new AtomicInteger();
		AuditSink alwaysFail = e -> {
			attempts.incrementAndGet();
			throw new IllegalStateException("db down");
		};
		try (ReliableAuditPublisher sync = new ReliableAuditPublisher(List.of(alwaysFail), false, 8, 2, metrics)) {
			SudarshanException ex = assertThrows(SudarshanException.class,
					() -> sync.publishRequired(event("e-1", "t1", NOW)));
			assertEquals(SecurityErrorCode.AUDIT_FAILURE, ex.errorCode());
			assertEquals(3, attempts.get());
			assertEquals(1, auditFailures.get());
			assertEquals(1, sync.fallbackEventCount());

			// Runtime publish falls back without throwing
			sync.publish(event("e-2", "t1", NOW));
			assertEquals(2, sync.fallbackEventCount());
		}

		// Async delivery drains cleanly on close
		List<AuditEvent> received = new CopyOnWriteArrayList<>();
		CountDownLatch latch = new CountDownLatch(2);
		AuditSink recording = e -> {
			received.add(e);
			latch.countDown();
		};
		try (ReliableAuditPublisher async = new ReliableAuditPublisher(List.of(recording), true, 1, 1, metrics)) {
			async.publish(event("e-3", "t1", NOW));
			async.publish(event("e-4", "t1", NOW));
			async.publish(event("e-5", "t1", NOW));
			assertTrue(latch.await(5, TimeUnit.SECONDS));
		}
		assertTrue(received.size() >= 2);
	}

	@Test
	void storeMaintainsHashChainFiltersRetainsAndNeutralizesCsvFormulas() {
		InMemoryAuditStore store = new InMemoryAuditStore();
		store.write(AuditEvent.builder(AuditCategory.POLICY, "=SUM(1,2)", AuditOutcome.SUCCESS)
			.eventId("old-1")
			.timestamp(NOW.minus(Duration.ofDays(120)))
			.tenantId("tenant-a")
			.correlationId(new CorrelationId("corr-1"))
			.build());
		store.write(event("new-1", "tenant-b", NOW));

		assertTrue(store.verifyChain().intact());
		assertEquals(2L, store.verifyChain().checkedCount());
		assertEquals(1,
				store
					.query(new AuditStore.AuditQuery(Optional.of("tenant-a"), Optional.empty(), Optional.empty(),
							Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), 0, 10))
					.size());

		AuditExportService export = new AuditExportService(store);
		String csv = export.exportCsv(AuditStore.AuditQuery.all(10));
		assertTrue(csv.contains("\"'=SUM(1,2)\""));

		String jsonl = export.exportJsonLines(AuditStore.AuditQuery.all(10));
		assertEquals(2, jsonl.lines().count());

		AuditRetentionService retention = new AuditRetentionService(store, Duration.ofDays(90),
				Clock.fixed(NOW, ZoneOffset.UTC));
		assertEquals(1L, retention.purgeExpired());
		assertEquals(1, store.query(AuditStore.AuditQuery.all(10)).size());
	}

	private static AuditEvent event(String id, String tenantId, Instant timestamp) {
		return AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
			.eventId(id)
			.timestamp(timestamp)
			.tenantId(tenantId)
			.actorId("alice")
			.build();
	}

}
