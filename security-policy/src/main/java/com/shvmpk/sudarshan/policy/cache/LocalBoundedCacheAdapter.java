package com.shvmpk.sudarshan.policy.cache;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.cache.CacheAdapter;

/**
 * Bounded, thread-safe in-process {@link CacheAdapter} with LRU eviction and strict
 * positive TTL enforcement.
 */
public final class LocalBoundedCacheAdapter implements CacheAdapter {

	/** Default maximum cached entries. */
	public static final int DEFAULT_MAX_ENTRIES = 10_000;

	private final int maxEntries;

	private final Clock clock;

	private final Map<String, CacheEntry> entries;

	/**
	 * Creates a cache with default capacity and system UTC clock.
	 */
	public LocalBoundedCacheAdapter() {
		this(DEFAULT_MAX_ENTRIES, Clock.systemUTC());
	}

	/**
	 * Creates a cache with explicit capacity and clock.
	 * @param maxEntries positive maximum entry count
	 * @param clock UTC clock for expiry checks
	 */
	public LocalBoundedCacheAdapter(int maxEntries, Clock clock) {
		if (maxEntries < 1) {
			throw new IllegalArgumentException("maxEntries must be at least 1");
		}
		this.maxEntries = maxEntries;
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.entries = new LinkedHashMap<>(Math.min(maxEntries, 256), 0.75f, true);
	}

	@Override
	public synchronized <T> Optional<T> get(String key, Class<T> type) {
		validateKey(key);
		Objects.requireNonNull(type, "type must not be null");
		CacheEntry entry = this.entries.get(key);
		if (entry == null) {
			return Optional.empty();
		}
		if (!this.clock.instant().isBefore(entry.expiresAt())) {
			this.entries.remove(key);
			return Optional.empty();
		}
		if (!type.isInstance(entry.value())) {
			this.entries.remove(key);
			return Optional.empty();
		}
		return Optional.of(type.cast(entry.value()));
	}

	@Override
	public synchronized <T> void put(String key, T value, Duration ttl) {
		validateKey(key);
		Objects.requireNonNull(value, "value must not be null");
		Objects.requireNonNull(ttl, "ttl must not be null");
		if (ttl.isZero() || ttl.isNegative()) {
			throw new IllegalArgumentException("ttl must be positive");
		}
		Instant expiresAt = this.clock.instant().plus(ttl);
		this.entries.put(key, new CacheEntry(value, expiresAt));
		while (this.entries.size() > this.maxEntries) {
			Iterator<String> iterator = this.entries.keySet().iterator();
			if (iterator.hasNext()) {
				iterator.next();
				iterator.remove();
			}
		}
	}

	@Override
	public synchronized boolean evict(String key) {
		validateKey(key);
		return this.entries.remove(key) != null;
	}

	/**
	 * Removes all entries whose keys start with {@code prefix}.
	 * @param prefix non-blank prefix
	 * @return number of evicted entries
	 */
	public synchronized int evictByPrefix(String prefix) {
		validateKey(prefix);
		int removed = 0;
		Iterator<String> iterator = this.entries.keySet().iterator();
		while (iterator.hasNext()) {
			if (iterator.next().startsWith(prefix)) {
				iterator.remove();
				removed++;
			}
		}
		return removed;
	}

	@Override
	public synchronized void clear() {
		this.entries.clear();
	}

	/**
	 * Returns current live entry count (including not-yet-pruned expired items).
	 * @return size
	 */
	public synchronized int size() {
		return this.entries.size();
	}

	private static void validateKey(String key) {
		if (key == null || key.isBlank()) {
			throw new IllegalArgumentException("cache key must not be blank");
		}
	}

	private record CacheEntry(Object value, Instant expiresAt) {
	}

}
