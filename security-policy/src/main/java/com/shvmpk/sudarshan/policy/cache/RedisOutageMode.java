package com.shvmpk.sudarshan.policy.cache;

/**
 * Policy cache behavior when an external Redis cache is unavailable.
 *
 * <p>
 * Both modes guarantee zero authorization bypass: {@link #FAIL_CLOSED} denies protected
 * access with {@code POLICY_ENGINE_UNAVAILABLE}, while {@link #FALLBACK_DELEGATE}
 * re-evaluates the authoritative delegate policy engine directly.
 * </p>
 */
public enum RedisOutageMode {

	FAIL_CLOSED, FALLBACK_DELEGATE

}
