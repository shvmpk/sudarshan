package com.shvmpk.sudarshan.policy.cache;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.cache.CacheAdapter;

import org.springframework.data.redis.core.StringRedisTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * Optional Redis-backed {@link CacheAdapter} using Spring Data Redis.
 *
 * <p>
 * Stores JSON-encoded values under a fixed namespace prefix so {@link #clear()} deletes
 * only Sudarshan-owned entries rather than flushing the shared Redis database.
 * </p>
 */
public final class RedisCacheAdapter implements CacheAdapter {

	/** Default key prefix isolating Sudarshan cache entries. */
	public static final String DEFAULT_KEY_PREFIX = "sudarshan:cache:";

	private final StringRedisTemplate redisTemplate;

	private final String keyPrefix;

	private final JsonMapper jsonMapper;

	public RedisCacheAdapter(StringRedisTemplate redisTemplate) {
		this(redisTemplate, DEFAULT_KEY_PREFIX);
	}

	public RedisCacheAdapter(StringRedisTemplate redisTemplate, String keyPrefix) {
		this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
		if (keyPrefix == null || keyPrefix.isBlank()) {
			throw new IllegalArgumentException("keyPrefix must not be blank");
		}
		this.keyPrefix = keyPrefix;
		this.jsonMapper = JsonMapper.builder().build();
	}

	@Override
	public <T> Optional<T> get(String key, Class<T> type) {
		validateKey(key);
		Objects.requireNonNull(type, "type must not be null");
		String raw = this.redisTemplate.opsForValue().get(this.keyPrefix + key);
		if (raw == null) {
			return Optional.empty();
		}
		if (type == String.class) {
			return Optional.of(type.cast(raw));
		}
		T decoded = this.jsonMapper.readValue(raw, type);
		return Optional.ofNullable(decoded);
	}

	@Override
	public <T> void put(String key, T value, Duration ttl) {
		validateKey(key);
		Objects.requireNonNull(value, "value must not be null");
		Objects.requireNonNull(ttl, "ttl must not be null");
		if (ttl.isZero() || ttl.isNegative()) {
			throw new IllegalArgumentException("ttl must be positive");
		}
		String encoded = (value instanceof String str) ? str : this.jsonMapper.writeValueAsString(value);
		this.redisTemplate.opsForValue().set(this.keyPrefix + key, encoded, ttl);
	}

	@Override
	public boolean evict(String key) {
		validateKey(key);
		return Boolean.TRUE.equals(this.redisTemplate.delete(this.keyPrefix + key));
	}

	@Override
	public void clear() {
		Set<String> keys = this.redisTemplate.keys(this.keyPrefix + "*");
		if (keys != null && !keys.isEmpty()) {
			this.redisTemplate.delete(keys);
		}
	}

	private static void validateKey(String key) {
		if (key == null || key.isBlank()) {
			throw new IllegalArgumentException("cache key must not be blank");
		}
	}

}
