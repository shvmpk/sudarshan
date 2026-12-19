package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Optional Redis integration settings bound from
 * {@code enterprise.security.integrations.redis.*}.
 *
 * <p>Redis-backed features are optional and absent from the Basic tier. No
 * host, connection URL, or credential is hardcoded. The password is never
 * printed by {@link #toString()}.</p>
 */
@ConfigurationProperties(prefix = "enterprise.security.integrations.redis")
public class RedisIntegrationProperties {

	/**
	 * Enables optional Redis-backed integration. Disabled by default.
	 */
	private boolean enabled = false;

	/**
	 * Redis connection URL, for example {@code rediss://redis.example:6379/0}.
	 * Required when Redis integration is enabled.
	 */
	@NotBlank(groups = ValidationGroups.RedisIntegration.class,
			message = ValidationMessages.REDIS_URL_REQUIRED)
	private String url;

	/**
	 * Optional Redis username. Usually supplied through an environment variable
	 * or external secret manager placeholder.
	 */
	private String username;

	/**
	 * Optional Redis password. Usually supplied through an environment variable
	 * or external secret manager placeholder and never logged.
	 */
	private String password;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public String getUrl() {
		return url;
	}

	public void setUrl(String url) {
		this.url = url;
	}

	public String getUsername() {
		return username;
	}

	public void setUsername(String username) {
		this.username = username;
	}

	public String getPassword() {
		return password;
	}

	public void setPassword(String password) {
		this.password = password;
	}

	@Override
	public String toString() {
		return "RedisIntegrationProperties[enabled=" + enabled
				+ ", urlConfigured=" + (url != null && !url.isBlank())
				+ ", usernameConfigured=" + (username != null && !username.isBlank())
				+ ", password=<redacted>]";
	}
}
