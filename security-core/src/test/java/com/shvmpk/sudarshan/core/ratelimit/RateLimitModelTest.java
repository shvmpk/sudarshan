package com.shvmpk.sudarshan.core.ratelimit;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RateLimitModelTest {

	@Test
	void rateLimitDecisionValidatesRetryAfterBounds() {
		assertTrue(RateLimitDecision.allow().allowed());
		assertEquals(0L, RateLimitDecision.allow().retryAfterSeconds());
		assertSame(RateLimitDecision.allow(), RateLimitDecision.allow());
		assertFalse(RateLimitDecision.deny().allowed());
		assertEquals(0L, RateLimitDecision.deny().retryAfterSeconds());
		assertSame(RateLimitDecision.deny(), RateLimitDecision.deny(0L));

		RateLimitDecision delayed = RateLimitDecision.deny(15L);
		assertFalse(delayed.allowed());
		assertEquals(15L, delayed.retryAfterSeconds());

		assertThrows(IllegalArgumentException.class, () -> new RateLimitDecision(false, -1L));
		assertThrows(IllegalArgumentException.class, () -> new RateLimitDecision(true, 1L));
	}

	@Test
	void rateLimitRequestValidatesInputsAndRedactsRemoteAddress() {
		RateLimitRequest request = new RateLimitRequest("POST", "/api/items", "203.0.113.10", "corr-1");

		assertEquals("POST", request.method());
		assertEquals("/api/items", request.path());
		assertEquals("203.0.113.10", request.remoteAddress().orElseThrow());
		assertEquals("corr-1", request.correlationId().orElseThrow());
		assertFalse(request.toString().contains("203.0.113.10"));
		assertTrue(request.toString().contains("<present>"));

		RateLimitRequest minimal = new RateLimitRequest("GET", "/public/ping", null, null);
		assertTrue(minimal.remoteAddress().isEmpty());
		assertTrue(minimal.correlationId().isEmpty());

		assertThrows(IllegalArgumentException.class, () -> new RateLimitRequest(" ", "/api", null, null));
		assertThrows(IllegalArgumentException.class, () -> new RateLimitRequest("GET", "", null, null));
	}

}
