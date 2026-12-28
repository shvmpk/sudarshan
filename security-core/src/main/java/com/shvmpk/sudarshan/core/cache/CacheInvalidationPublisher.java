package com.shvmpk.sudarshan.core.cache;

/**
 * Publishes cache invalidation messages so sibling instances evict stale entries promptly
 * after policy or authorization mutations.
 */
@FunctionalInterface
public interface CacheInvalidationPublisher {

	/**
	 * Publishes an invalidation message.
	 * @param message immutable invalidation message
	 */
	void publish(CacheInvalidationMessage message);

}
