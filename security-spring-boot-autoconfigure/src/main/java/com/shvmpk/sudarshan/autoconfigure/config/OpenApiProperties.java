package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * OpenAPI/Swagger documentation security settings bound from
 * {@code enterprise.security.openapi.*}.
 *
 * <p>
 * Documentation endpoints are disabled by default for protected applications. Enabling
 * them exposes endpoints behind authentication by default and activates schema
 * sanitization when SpringDoc is present.
 * </p>
 */
@ConfigurationProperties(prefix = "enterprise.security.openapi")
public class OpenApiProperties {

	/**
	 * Enables OpenAPI/Swagger documentation endpoints. Defaults to {@code false} so
	 * protected applications do not expose API metadata unless explicitly opted in.
	 */
	private boolean enabled = false;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	@Override
	public String toString() {
		return "OpenApiProperties[enabled=" + enabled + "]";
	}

}
