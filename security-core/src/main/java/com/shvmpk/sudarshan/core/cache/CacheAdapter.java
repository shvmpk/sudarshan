package com.shvmpk.sudarshan.core.cache;

import java.time.Duration;
import java.util.Optional;

/**
 * Cache abstraction used by optional framework features such as policy
 * decision caching.
 *
 * <p>Implementations must reject null or blank keys, null values, null value
 * types, and non-positive TTLs. Cached values must never contain raw tokens,
 * credentials, secrets, or unnecessary personal data.</p>
 */
public interface CacheAdapter {

	/**
	 * Looks up a cached value.
	 *
	 * @param key cache key
	 * @param type expected value type
	 * @param <T> value type
	 * @return cached value, or empty on a cache miss
	 */
	<T> Optional<T> get(String key, Class<T> type);

	/**
	 * Stores a value with a positive bounded time-to-live.
	 *
	 * @param key cache key
	 * @param value value to cache
	 * @param ttl positive time-to-live
	 * @param <T> value type
	 */
	<T> void put(String key, T value, Duration ttl);

	/**
	 * Removes a cached entry.
	 *
	 * @param key cache key
	 * @return true when an entry existed and was removed
	 */
	boolean evict(String key);

	/**
	 * Clears all entries owned by this framework cache adapter.
	 */
	void clear();
}
