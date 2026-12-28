package com.shvmpk.sudarshan.policy.cache;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.cache.CacheAdapter;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationMessage;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.policy.PolicyMutationEvent;
import com.shvmpk.sudarshan.policy.PolicyMutationType;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CachingPolicyEngineTest {

	private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");

	@Test
	void cachesDeterministicDecisionsAndHashesSensitiveInputsOutOfKeys() {
		AuthorizationRequest r1 = AuthorizationRequest
			.builder(AuthenticationContext.builder("alice-secret-sub")
				.attributes(Map.of("email", "alice@example.com"))
				.build(), Resource.of("invoice", "inv-1"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("billing")
			.build();
		AuthorizationRequest r2 = AuthorizationRequest
			.builder(AuthenticationContext.builder("alice-secret-sub")
				.attributes(Map.of("email", "alice@example.com"))
				.build(), Resource.of("invoice", "inv-1"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-b"))
			.applicationId("billing")
			.build();

		String k1 = PolicyDecisionCacheKey.build(CachingPolicyEngine.CACHE_NAME, 1L, r1);
		String k2 = PolicyDecisionCacheKey.build(CachingPolicyEngine.CACHE_NAME, 1L, r2);
		String k3 = PolicyDecisionCacheKey.build(CachingPolicyEngine.CACHE_NAME, 2L, r1);
		assertNotEquals(k1, k2);
		assertNotEquals(k1, k3);
		assertFalse(k1.contains("alice-secret-sub"));
		assertFalse(k1.contains("alice@example.com"));
		assertFalse(k1.contains("tenant-a"));

		AtomicInteger calls = new AtomicInteger();
		CachingPolicyEngine engine = new CachingPolicyEngine(req -> {
			calls.incrementAndGet();
			return AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED);
		}, new LocalBoundedCacheAdapter(16, Clock.fixed(NOW, ZoneOffset.UTC)), Duration.ofMinutes(1));

		assertTrue(engine.evaluate(r1).isAllowed());
		assertTrue(engine.evaluate(r1).isAllowed());
		assertEquals(1, calls.get());
		assertTrue(engine.evaluate(r2).isAllowed());
		assertEquals(2, calls.get());
	}

	@Test
	void invalidatesLocallyAndPropagatesToRemoteSiblingWhileIgnoringSelfOrigin() {
		List<CacheInvalidationMessage> published = new ArrayList<>();
		AtomicInteger callsA = new AtomicInteger();
		AtomicInteger callsB = new AtomicInteger();
		AtomicReference<AuthorizationDecision> decision = new AtomicReference<>(
				AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED));
		Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

		CachingPolicyEngine nodeA = new CachingPolicyEngine(req -> {
			callsA.incrementAndGet();
			return decision.get();
		}, new LocalBoundedCacheAdapter(16, clock), Duration.ofMinutes(5), RedisOutageMode.FALLBACK_DELEGATE,
				published::add, clock, "node-a");
		CachingPolicyEngine nodeB = new CachingPolicyEngine(req -> {
			callsB.incrementAndGet();
			return decision.get();
		}, new LocalBoundedCacheAdapter(16, clock), Duration.ofMinutes(5), RedisOutageMode.FALLBACK_DELEGATE, msg -> {
		}, clock, "node-b");

		AuthorizationRequest req = AuthorizationRequest
			.builder(AuthenticationContext.of("alice"), Resource.of("doc"), Action.of("READ"))
			.build();
		assertTrue(nodeA.evaluate(req).isAllowed());
		assertTrue(nodeB.evaluate(req).isAllowed());
		assertEquals(1, callsA.get());
		assertEquals(1, callsB.get());

		decision.set(AuthorizationDecision.deny(PolicyReasonCodes.POLICY_DENIED));
		nodeA.onMutation(new PolicyMutationEvent(PolicyMutationType.ACTIVATED, "p1", Optional.of(PolicyScope.global()),
				Optional.of(2L), NOW));
		assertEquals(1, published.size());
		long epochBeforeSelf = nodeA.currentEpoch();
		nodeA.onInvalidate(published.get(0));
		assertEquals(epochBeforeSelf, nodeA.currentEpoch());

		nodeB.onInvalidate(published.get(0));
		assertTrue(nodeA.evaluate(req).isDenied());
		assertTrue(nodeB.evaluate(req).isDenied());
		assertEquals(2, callsA.get());
		assertEquals(2, callsB.get());
	}

	@Test
	void outageHonorsFailClosedAndFallbackDelegateAndNeverCachesOutageErrors() {
		AuthorizationRequest req = AuthorizationRequest
			.builder(AuthenticationContext.of("alice"), Resource.of("doc"), Action.of("READ"))
			.build();
		CacheAdapter failingCache = new CacheAdapter() {
			@Override
			public <T> Optional<T> get(String key, Class<T> type) {
				throw new IllegalStateException("redis down");
			}

			@Override
			public <T> void put(String key, T value, Duration ttl) {
				throw new IllegalStateException("redis down");
			}

			@Override
			public boolean evict(String key) {
				throw new IllegalStateException("redis down");
			}

			@Override
			public void clear() {
				throw new IllegalStateException("redis down");
			}
		};

		CachingPolicyEngine failClosed = new CachingPolicyEngine(
				r -> AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED), failingCache, Duration.ofMinutes(1),
				RedisOutageMode.FAIL_CLOSED, msg -> {
				}, Clock.fixed(NOW, ZoneOffset.UTC), "n1");
		AuthorizationDecision denied = failClosed.evaluate(req);
		assertTrue(denied.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), denied.reasonCodes());

		CachingPolicyEngine fallback = new CachingPolicyEngine(
				r -> AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED), failingCache, Duration.ofMinutes(1),
				RedisOutageMode.FALLBACK_DELEGATE, msg -> {
				}, Clock.fixed(NOW, ZoneOffset.UTC), "n2");
		assertTrue(fallback.evaluate(req).isAllowed());

		AtomicInteger transientCalls = new AtomicInteger();
		CachingPolicyEngine noErrorCaching = new CachingPolicyEngine(r -> {
			if (transientCalls.incrementAndGet() == 1) {
				return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE);
			}
			return AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED);
		}, new LocalBoundedCacheAdapter(16, Clock.fixed(NOW, ZoneOffset.UTC)), Duration.ofMinutes(5));
		assertTrue(noErrorCaching.evaluate(req).isDenied());
		assertTrue(noErrorCaching.evaluate(req).isAllowed());
		assertEquals(2, transientCalls.get());
	}

	@Test
	void localCacheEnforcesBoundsAndExpiry() {
		AtomicReference<Instant> now = new AtomicReference<>(NOW);
		Clock clock = new Clock() {
			@Override
			public ZoneOffset getZone() {
				return ZoneOffset.UTC;
			}

			@Override
			public Clock withZone(java.time.ZoneId zone) {
				return this;
			}

			@Override
			public Instant instant() {
				return now.get();
			}
		};
		LocalBoundedCacheAdapter cache = new LocalBoundedCacheAdapter(2, clock);
		cache.put("a", "1", Duration.ofSeconds(10));
		cache.put("b", "2", Duration.ofSeconds(10));
		cache.put("c", "3", Duration.ofSeconds(10));
		assertEquals(2, cache.size());
		assertTrue(cache.get("a", String.class).isEmpty());
		assertEquals(Optional.of("3"), cache.get("c", String.class));

		now.set(NOW.plusSeconds(11));
		assertTrue(cache.get("c", String.class).isEmpty());
	}

}
