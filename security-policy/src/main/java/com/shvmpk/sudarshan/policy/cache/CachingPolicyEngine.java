package com.shvmpk.sudarshan.policy.cache;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.cache.CacheAdapter;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationListener;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationMessage;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationPublisher;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.policy.PolicyMutationEvent;
import com.shvmpk.sudarshan.policy.PolicyMutationListener;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Versioned caching decorator for any {@link PolicyEngine}.
 *
 * <p>
 * Caches only deterministic {@code ALLOW} and {@code DENY} decisions (never transient
 * outage or evaluation failures) under SHA-256 hashed keys carrying tenant, application,
 * resource, action, and policy epoch version. Policy mutations bump the epoch, clear
 * local entries, and publish cross-instance invalidations. External cache outages honor
 * {@link RedisOutageMode} without ever bypassing policy evaluation.
 * </p>
 */
public final class CachingPolicyEngine implements PolicyEngine, PolicyMutationListener, CacheInvalidationListener {

	/** Logical cache namespace for policy decisions. */
	public static final String CACHE_NAME = "sudarshan-policy-decisions";

	/** Default bounded TTL for cached policy decisions. */
	public static final Duration DEFAULT_TTL = Duration.ofMinutes(5);

	private static final Logger log = LoggerFactory.getLogger(CachingPolicyEngine.class);

	private final PolicyEngine delegate;

	private final CacheAdapter cache;

	private final Duration ttl;

	private final RedisOutageMode outageMode;

	private final CacheInvalidationPublisher invalidationPublisher;

	private final Clock clock;

	private final String instanceId;

	private final AtomicLong policyEpoch = new AtomicLong(1L);

	/**
	 * Creates a caching policy engine using local-only invalidation and safe
	 * fallback-to-delegate on cache errors.
	 * @param delegate authoritative policy engine
	 * @param cache bounded cache adapter
	 * @param ttl positive cache TTL
	 */
	public CachingPolicyEngine(PolicyEngine delegate, CacheAdapter cache, Duration ttl) {
		this(delegate, cache, ttl, RedisOutageMode.FALLBACK_DELEGATE, message -> {
		}, Clock.systemUTC(), UUID.randomUUID().toString());
	}

	/**
	 * Creates a caching policy engine with cross-instance invalidation support.
	 * @param delegate authoritative policy engine
	 * @param cache cache adapter (local or Redis-backed)
	 * @param ttl positive TTL
	 * @param outageMode behavior on cache read/write failure
	 * @param invalidationPublisher publisher notified on policy mutations
	 * @param clock UTC clock
	 * @param instanceId unique identifier for this runtime instance
	 */
	public CachingPolicyEngine(PolicyEngine delegate, CacheAdapter cache, Duration ttl, RedisOutageMode outageMode,
			CacheInvalidationPublisher invalidationPublisher, Clock clock, String instanceId) {
		this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
		this.cache = Objects.requireNonNull(cache, "cache must not be null");
		this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
		if (ttl.isZero() || ttl.isNegative()) {
			throw new IllegalArgumentException("ttl must be positive");
		}
		this.outageMode = Objects.requireNonNull(outageMode, "outageMode must not be null");
		this.invalidationPublisher = Objects.requireNonNull(invalidationPublisher,
				"invalidationPublisher must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		if (instanceId == null || instanceId.isBlank()) {
			throw new IllegalArgumentException("instanceId must not be blank");
		}
		this.instanceId = instanceId;
	}

	/**
	 * Returns the current policy epoch embedded in cache keys.
	 * @return epoch version
	 */
	public long currentEpoch() {
		return this.policyEpoch.get();
	}

	/**
	 * Returns this engine instance identifier.
	 * @return instance identifier
	 */
	public String instanceId() {
		return this.instanceId;
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		long epochBefore = this.policyEpoch.get();
		String key = PolicyDecisionCacheKey.build(CACHE_NAME, epochBefore, request);
		try {
			Optional<String> cached = this.cache.get(key, String.class);
			if (cached.isPresent()) {
				AuthorizationDecision parsed = deserialize(cached.get());
				if (parsed != null) {
					return parsed;
				}
			}
		}
		catch (RuntimeException failure) {
			log.warn("Policy cache read failed; applying outageMode={}", this.outageMode);
			if (this.outageMode == RedisOutageMode.FAIL_CLOSED) {
				return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE);
			}
			return evaluateDelegate(request);
		}

		AuthorizationDecision decision = evaluateDelegate(request);
		// Only cache deterministic outcomes when no mutation invalidated the epoch
		// mid-flight.
		if (isCacheable(decision) && this.policyEpoch.get() == epochBefore) {
			try {
				this.cache.put(key, serialize(decision), this.ttl);
			}
			catch (RuntimeException failure) {
				log.warn("Policy cache write failed; continuing without stale cache entry");
			}
		}
		return decision;
	}

	@Override
	public void onMutation(PolicyMutationEvent event) {
		Objects.requireNonNull(event, "event must not be null");
		long newEpoch = this.policyEpoch.incrementAndGet();
		try {
			this.cache.clear();
		}
		catch (RuntimeException failure) {
			log.warn("Policy cache clear failed after mutation epoch={}", newEpoch);
		}
		try {
			this.invalidationPublisher.publish(
					CacheInvalidationMessage.clearAll(CACHE_NAME, newEpoch, this.instanceId, this.clock.instant()));
		}
		catch (RuntimeException failure) {
			log.warn("Policy cache invalidation broadcast failed epoch={}", newEpoch);
		}
	}

	@Override
	public void onInvalidate(CacheInvalidationMessage message) {
		Objects.requireNonNull(message, "message must not be null");
		if (!CACHE_NAME.equals(message.cacheName())) {
			return;
		}
		if (this.instanceId.equals(message.originInstanceId())) {
			return;
		}
		this.policyEpoch.updateAndGet(current -> Math.max(current + 1L, message.version() + 1L));
		try {
			this.cache.clear();
		}
		catch (RuntimeException failure) {
			log.warn("Policy cache clear failed handling remote invalidation");
		}
	}

	private AuthorizationDecision evaluateDelegate(AuthorizationRequest request) {
		try {
			AuthorizationDecision decision = this.delegate.evaluate(request);
			return (decision != null) ? decision
					: AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
	}

	private static boolean isCacheable(AuthorizationDecision decision) {
		if (decision == null || decision.outcome() == DecisionOutcome.ABSTAIN) {
			return false;
		}
		return !decision.reasonCodes().contains(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE)
				&& !decision.reasonCodes().contains(PolicyReasonCodes.POLICY_EVALUATION_FAILED)
				&& !decision.reasonCodes().contains(PolicyReasonCodes.POLICY_STORAGE_FAILED);
	}

	private static String serialize(AuthorizationDecision decision) {
		String reason = decision.reasonCodes().isEmpty()
				? (decision.isAllowed() ? PolicyReasonCodes.POLICY_ALLOWED : PolicyReasonCodes.POLICY_DENIED)
				: decision.reasonCodes().iterator().next();
		return decision.outcome().name() + "|" + reason;
	}

	private static AuthorizationDecision deserialize(String encoded) {
		int separator = encoded.indexOf('|');
		if (separator <= 0 || separator >= encoded.length() - 1) {
			return null;
		}
		String outcome = encoded.substring(0, separator);
		String reason = encoded.substring(separator + 1);
		if (DecisionOutcome.ALLOW.name().equals(outcome)) {
			return AuthorizationDecision.allow(reason);
		}
		if (DecisionOutcome.DENY.name().equals(outcome)) {
			return AuthorizationDecision.deny(reason);
		}
		return null;
	}

}
