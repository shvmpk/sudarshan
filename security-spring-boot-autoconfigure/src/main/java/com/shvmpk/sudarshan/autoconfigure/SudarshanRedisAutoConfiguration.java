package com.shvmpk.sudarshan.autoconfigure;

import java.net.URI;

import com.shvmpk.sudarshan.autoconfigure.config.RedisIntegrationProperties;
import com.shvmpk.sudarshan.core.cache.CacheAdapter;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationPublisher;
import com.shvmpk.sudarshan.policy.cache.RedisCacheAdapter;
import com.shvmpk.sudarshan.policy.cache.RedisCacheInvalidationBus;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisPassword;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

/**
 * Isolated auto-configuration for optional Redis-backed caching and cross-instance cache
 * invalidation.
 *
 * <p>
 * Activated only when {@code enterprise.security.integrations.redis.enabled=true} and
 * Spring Data Redis plus {@code security-policy} are present. Registers no connections,
 * templates, or listeners while disabled.
 * </p>
 */
@AutoConfiguration(before = SudarshanOptionalFeatureAutoConfiguration.class, after = SudarshanAutoConfiguration.class)
@ConditionalOnProperty(prefix = "enterprise.security.integrations.redis", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = { "org.springframework.data.redis.connection.RedisConnectionFactory",
		"org.springframework.data.redis.core.StringRedisTemplate", "com.shvmpk.sudarshan.policy.PolicyModule" })
public class SudarshanRedisAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean(RedisConnectionFactory.class)
	LettuceConnectionFactory sudarshanRedisConnectionFactory(RedisIntegrationProperties properties) {
		URI uri = URI.create(properties.getUrl().trim());
		String scheme = uri.getScheme();
		boolean ssl = "rediss".equalsIgnoreCase(scheme);
		if (!ssl && !"redis".equalsIgnoreCase(scheme)) {
			throw new IllegalArgumentException("Redis URL must use redis:// or rediss:// scheme");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalArgumentException("Redis URL must specify a host");
		}
		int port = (uri.getPort() > 0) ? uri.getPort() : 6379;
		RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(uri.getHost(), port);
		if (uri.getPath() != null && uri.getPath().length() > 1) {
			String dbSegment = uri.getPath().substring(1);
			if (!dbSegment.isBlank()) {
				config.setDatabase(Integer.parseInt(dbSegment));
			}
		}
		if (properties.getUsername() != null && !properties.getUsername().isBlank()) {
			config.setUsername(properties.getUsername());
		}
		if (properties.getPassword() != null && !properties.getPassword().isEmpty()) {
			config.setPassword(RedisPassword.of(properties.getPassword()));
		}
		LettuceClientConfiguration.LettuceClientConfigurationBuilder clientBuilder = LettuceClientConfiguration
			.builder()
			.commandTimeout(java.time.Duration.ofSeconds(2));
		if (ssl) {
			clientBuilder.useSsl();
		}
		return new LettuceConnectionFactory(config, clientBuilder.build());
	}

	@Bean
	@ConditionalOnMissingBean(name = "sudarshanStringRedisTemplate")
	StringRedisTemplate sudarshanStringRedisTemplate(RedisConnectionFactory connectionFactory) {
		return new StringRedisTemplate(connectionFactory);
	}

	@Bean
	@ConditionalOnMissingBean(CacheAdapter.class)
	CacheAdapter sudarshanRedisCacheAdapter(StringRedisTemplate sudarshanStringRedisTemplate) {
		return new RedisCacheAdapter(sudarshanStringRedisTemplate);
	}

	@Bean
	@ConditionalOnMissingBean(RedisCacheInvalidationBus.class)
	RedisCacheInvalidationBus sudarshanRedisCacheInvalidationBus(StringRedisTemplate sudarshanStringRedisTemplate) {
		return new RedisCacheInvalidationBus(sudarshanStringRedisTemplate);
	}

	@Bean
	@ConditionalOnMissingBean(CacheInvalidationPublisher.class)
	CacheInvalidationPublisher sudarshanCacheInvalidationPublisher(RedisCacheInvalidationBus bus) {
		return bus;
	}

	@Bean
	@ConditionalOnMissingBean(name = "sudarshanRedisMessageListenerContainer")
	RedisMessageListenerContainer sudarshanRedisMessageListenerContainer(RedisConnectionFactory connectionFactory,
			RedisCacheInvalidationBus bus) {
		RedisMessageListenerContainer container = new RedisMessageListenerContainer();
		container.setConnectionFactory(connectionFactory);
		container.addMessageListener(bus, new ChannelTopic(bus.channel()));
		return container;
	}

}
