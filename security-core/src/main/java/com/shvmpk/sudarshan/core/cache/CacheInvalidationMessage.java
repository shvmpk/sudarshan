package com.shvmpk.sudarshan.core.cache;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable cross-instance cache invalidation message.
 *
 * <p>
 * Messages carry only cache identity, optional key/prefix, monotonic epoch version,
 * originating instance identifier, and UTC timestamp. They must never contain cached
 * values, credentials, tokens, or personal data.
 * </p>
 *
 * @param cacheName logical cache namespace
 * @param keyOrPrefix optional key or prefix to evict; empty clears the cache
 * @param version non-negative epoch/version associated with the invalidation
 * @param originInstanceId identifier of the instance publishing the message
 * @param timestamp UTC instant when the invalidation was emitted
 */
public record CacheInvalidationMessage(String cacheName, Optional<String> keyOrPrefix, long version,
		String originInstanceId, Instant timestamp) {

	public CacheInvalidationMessage {
		cacheName = ImmutableData.requireToken(cacheName, "cacheName", 128);
		keyOrPrefix = ImmutableData.requireOptionalText(
				Objects.requireNonNull(keyOrPrefix, "keyOrPrefix must not be null"), "keyOrPrefix", 512);
		if (version < 0) {
			throw new IllegalArgumentException("version must not be negative");
		}
		originInstanceId = ImmutableData.requireToken(originInstanceId, "originInstanceId", 128);
		timestamp = Objects.requireNonNull(timestamp, "timestamp must not be null");
	}

	/**
	 * Creates a full-cache invalidation message.
	 * @param cacheName cache namespace
	 * @param version epoch/version
	 * @param originInstanceId originating instance ID
	 * @param timestamp UTC timestamp
	 * @return immutable invalidation message
	 */
	public static CacheInvalidationMessage clearAll(String cacheName, long version, String originInstanceId,
			Instant timestamp) {
		return new CacheInvalidationMessage(cacheName, Optional.empty(), version, originInstanceId, timestamp);
	}

	/**
	 * Creates a key- or prefix-scoped invalidation message.
	 * @param cacheName cache namespace
	 * @param keyOrPrefix key or prefix to invalidate
	 * @param version epoch/version
	 * @param originInstanceId originating instance ID
	 * @param timestamp UTC timestamp
	 * @return immutable invalidation message
	 */
	public static CacheInvalidationMessage forKeyOrPrefix(String cacheName, String keyOrPrefix, long version,
			String originInstanceId, Instant timestamp) {
		return new CacheInvalidationMessage(cacheName,
				Optional.of(Objects.requireNonNull(keyOrPrefix, "keyOrPrefix must not be null")), version,
				originInstanceId, timestamp);
	}

}
