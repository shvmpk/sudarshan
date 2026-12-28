package com.shvmpk.sudarshan.core.cache;

/**
 * Listener notified when a cache invalidation message arrives.
 */
@FunctionalInterface
public interface CacheInvalidationListener {

	/**
	 * Handles a received invalidation message.
	 * @param message immutable invalidation message
	 */
	void onInvalidate(CacheInvalidationMessage message);

}
