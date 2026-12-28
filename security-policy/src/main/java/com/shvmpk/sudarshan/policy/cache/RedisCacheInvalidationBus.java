package com.shvmpk.sudarshan.policy.cache;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import com.shvmpk.sudarshan.core.cache.CacheInvalidationListener;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationMessage;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationPublisher;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.data.redis.core.StringRedisTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Redis Pub/Sub cross-instance cache invalidation publisher and listener.
 *
 * <p>
 * Messages carry only cache identity, optional key/prefix, epoch version, origin instance
 * ID, and timestamp — never cached decisions or credentials.
 * </p>
 */
public final class RedisCacheInvalidationBus implements CacheInvalidationPublisher, MessageListener {

	/** Default Redis Pub/Sub topic for policy invalidation events. */
	public static final String DEFAULT_CHANNEL = "sudarshan:cache:invalidation";

	private static final Logger log = LoggerFactory.getLogger(RedisCacheInvalidationBus.class);

	private final StringRedisTemplate redisTemplate;

	private final String channel;

	private final JsonMapper jsonMapper;

	private final List<CacheInvalidationListener> listeners = new CopyOnWriteArrayList<>();

	public RedisCacheInvalidationBus(StringRedisTemplate redisTemplate) {
		this(redisTemplate, DEFAULT_CHANNEL);
	}

	public RedisCacheInvalidationBus(StringRedisTemplate redisTemplate, String channel) {
		this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
		if (channel == null || channel.isBlank()) {
			throw new IllegalArgumentException("channel must not be blank");
		}
		this.channel = channel;
		this.jsonMapper = JsonMapper.builder().build();
	}

	public String channel() {
		return this.channel;
	}

	public void registerListener(CacheInvalidationListener listener) {
		this.listeners.add(Objects.requireNonNull(listener, "listener must not be null"));
	}

	@Override
	public void publish(CacheInvalidationMessage message) {
		Objects.requireNonNull(message, "message must not be null");
		java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
		payload.put("cacheName", message.cacheName());
		message.keyOrPrefix().ifPresent(value -> payload.put("keyOrPrefix", value));
		payload.put("version", message.version());
		payload.put("originInstanceId", message.originInstanceId());
		payload.put("timestamp", message.timestamp().toString());
		String json = this.jsonMapper.writeValueAsString(payload);
		this.redisTemplate.convertAndSend(this.channel, json);
	}

	@Override
	public void onMessage(Message message, byte[] pattern) {
		if (message == null || message.getBody() == null) {
			return;
		}
		try {
			String body = new String(message.getBody(), StandardCharsets.UTF_8);
			JsonNode root = this.jsonMapper.readTree(body);
			if (root == null || !root.isObject()) {
				return;
			}
			String cacheName = root.path("cacheName").asString(null);
			String origin = root.path("originInstanceId").asString(null);
			String timestampRaw = root.path("timestamp").asString(null);
			if (cacheName == null || origin == null || timestampRaw == null || !root.has("version")) {
				return;
			}
			long version = root.path("version").asLong(-1L);
			Optional<String> keyOrPrefix = root.hasNonNull("keyOrPrefix")
					? Optional.of(root.get("keyOrPrefix").asString()) : Optional.empty();
			CacheInvalidationMessage event = new CacheInvalidationMessage(cacheName, keyOrPrefix, version, origin,
					Instant.parse(timestampRaw));
			for (CacheInvalidationListener listener : this.listeners) {
				try {
					listener.onInvalidate(event);
				}
				catch (RuntimeException failure) {
					log.warn("Cache invalidation listener failed for cache={}", event.cacheName());
				}
			}
		}
		catch (RuntimeException failure) {
			log.warn("Ignored malformed cache invalidation message on channel={}", this.channel);
		}
	}

}
