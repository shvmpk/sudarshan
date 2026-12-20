package com.shvmpk.sudarshan.core.ratelimit;

/**
 * Immutable decision returned by a {@link RateLimiter} evaluation.
 *
 * @param allowed whether the request is permitted to proceed
 * @param retryAfterSeconds optional non-negative retry delay in seconds when
 * denied ({@code 0} omits the {@code Retry-After} header)
 */
public record RateLimitDecision(boolean allowed, long retryAfterSeconds) {

	private static final RateLimitDecision ALLOW = new RateLimitDecision(true, 0L);

	private static final RateLimitDecision DENY = new RateLimitDecision(false, 0L);

	public RateLimitDecision {
		if (retryAfterSeconds < 0L) {
			throw new IllegalArgumentException("retryAfterSeconds must not be negative");
		}
		if (allowed && retryAfterSeconds > 0L) {
			throw new IllegalArgumentException("retryAfterSeconds must be 0 when allowed");
		}
	}

	public static RateLimitDecision allow() {
		return ALLOW;
	}

	public static RateLimitDecision deny() {
		return DENY;
	}

	public static RateLimitDecision deny(long retryAfterSeconds) {
		if (retryAfterSeconds == 0L) {
			return DENY;
		}
		return new RateLimitDecision(false, retryAfterSeconds);
	}

}
