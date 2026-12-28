package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Optional OPA integration settings bound from
 * {@code enterprise.security.integrations.opa.*}.
 *
 * <p>
 * OPA communication uses Spring REST support; no OPA Java client is required. When
 * enabled, external calls fail closed on unavailability.
 * </p>
 */
@ConfigurationProperties(prefix = "enterprise.security.integrations.opa")
public class OpaIntegrationProperties {

	/**
	 * Enables optional Open Policy Agent integration. Disabled by default.
	 */
	private boolean enabled = false;

	/**
	 * OPA base URL used for policy evaluation requests. Required when OPA integration is
	 * enabled.
	 */
	@NotBlank(groups = ValidationGroups.OpaIntegration.class, message = ValidationMessages.OPA_BASE_URL_REQUIRED)
	private String baseUrl;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public String getBaseUrl() {
		return baseUrl;
	}

	public void setBaseUrl(String baseUrl) {
		this.baseUrl = baseUrl;
	}

	@Override
	public String toString() {
		return "OpaIntegrationProperties[enabled=" + enabled + ", baseUrlConfigured="
				+ (baseUrl != null && !baseUrl.isBlank()) + "]";
	}

}
