package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Keycloak Admin REST settings bound from {@code enterprise.security.keycloak.admin.*}.
 *
 * <p>
 * These settings are required only when
 * {@code enterprise.security.identity-management.enabled=true}. The client secret is
 * usually supplied through an environment variable or external secret manager placeholder
 * and is never printed by {@link #toString()}.
 * </p>
 */
@ConfigurationProperties(prefix = "enterprise.security.keycloak.admin")
public class KeycloakAdminProperties {

	/**
	 * Base URL for Keycloak Admin REST calls. Required when identity management is
	 * enabled.
	 */
	@NotBlank(groups = ValidationGroups.IdentityManagement.class,
			message = ValidationMessages.KEYCLOAK_ADMIN_BASE_URL_REQUIRED)
	private String baseUrl;

	/**
	 * Client identifier authorized for Keycloak Admin REST operations. Required when
	 * identity management is enabled.
	 */
	@NotBlank(groups = ValidationGroups.IdentityManagement.class,
			message = ValidationMessages.KEYCLOAK_ADMIN_CLIENT_ID_REQUIRED)
	private String clientId;

	/**
	 * Client secret for Keycloak Admin REST operations. Required when identity management
	 * is enabled. Usually supplied through an environment variable or external secret
	 * manager placeholder.
	 */
	@NotBlank(groups = ValidationGroups.IdentityManagement.class,
			message = ValidationMessages.KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED)
	private String clientSecret;

	public String getBaseUrl() {
		return baseUrl;
	}

	public void setBaseUrl(String baseUrl) {
		this.baseUrl = baseUrl;
	}

	public String getClientId() {
		return clientId;
	}

	public void setClientId(String clientId) {
		this.clientId = clientId;
	}

	public String getClientSecret() {
		return clientSecret;
	}

	public void setClientSecret(String clientSecret) {
		this.clientSecret = clientSecret;
	}

	@Override
	public String toString() {
		return "KeycloakAdminProperties[baseUrlConfigured=" + (baseUrl != null && !baseUrl.isBlank())
				+ ", clientIdConfigured=" + (clientId != null && !clientId.isBlank()) + ", clientSecret=<redacted>]";
	}

}
