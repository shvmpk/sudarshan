package com.shvmpk.sudarshan.core.ratelimit;

/**
 * Extension SPI for integrating application- or infrastructure-backed rate limiting into
 * the Sudarshan security filter chain.
 *
 * <p>
 * No default implementation is forced. When an application registers a
 * {@code RateLimiter} bean, the security filter chain enforces it before bearer token
 * decoding and returns a sanitized HTTP {@code 429} response on denial. Exceptions thrown
 * by an implementation fail closed with HTTP {@code 503}.
 * </p>
 */
@FunctionalInterface
public interface RateLimiter {

	/**
	 * Evaluates whether the incoming request may proceed.
	 * @param request sanitized request metadata
	 * @return allow or deny decision
	 */
	RateLimitDecision evaluate(RateLimitRequest request);

}
