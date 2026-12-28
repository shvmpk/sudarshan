package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.Objects;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Identity-provider selection bound from {@code enterprise.security.provider.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.provider")
public class ProviderProperties {

	/**
	 * Supported centralized identity providers.
	 */
	public enum ProviderType {

		/** Keycloak is the centralized identity provider. */
		KEYCLOAK

	}

	/**
	 * Selected identity provider. Keycloak is the only supported provider and the secure
	 * default.
	 */
	private ProviderType type = ProviderType.KEYCLOAK;

	public ProviderType getType() {
		return type;
	}

	public void setType(ProviderType type) {
		this.type = Objects.requireNonNull(type, "provider type must not be null");
	}

	@Override
	public String toString() {
		return "ProviderProperties[type=" + type + "]";
	}

}
