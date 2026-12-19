package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Keycloak connection settings bound from {@code enterprise.security.keycloak.*}.
 *
 * <p>No server URL, realm, client identifier, or issuer is hardcoded. Values
 * may be supplied through YAML, environment variables, or placeholders backed
 * by an external secret manager.</p>
 */
@ConfigurationProperties(prefix = "enterprise.security.keycloak")
public class KeycloakProperties {

	/**
	 * Keycloak server base URL used for discovery and supported REST calls.
	 */
	@NotBlank(groups = ValidationGroups.Basic.class, message = ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED)
	private String serverUrl;

	/**
	 * Keycloak realm that issues tokens for this application.
	 */
	@NotBlank(groups = ValidationGroups.Basic.class, message = ValidationMessages.KEYCLOAK_REALM_REQUIRED)
	private String realm;

	/**
	 * Keycloak OAuth2/OIDC client identifier accepted for this resource server.
	 */
	@NotBlank(groups = ValidationGroups.Basic.class, message = ValidationMessages.KEYCLOAK_CLIENT_ID_REQUIRED)
	private String clientId;

	/**
	 * Expected token issuer URI. Discovery/JWK resolution uses this configured
	 * issuer; it is never hardcoded.
	 */
	@NotBlank(groups = ValidationGroups.Basic.class, message = ValidationMessages.KEYCLOAK_ISSUER_URI_REQUIRED)
	private String issuerUri;

	public String getServerUrl() {
		return serverUrl;
	}

	public void setServerUrl(String serverUrl) {
		this.serverUrl = serverUrl;
	}

	public String getRealm() {
		return realm;
	}

	public void setRealm(String realm) {
		this.realm = realm;
	}

	public String getClientId() {
		return clientId;
	}

	public void setClientId(String clientId) {
		this.clientId = clientId;
	}

	public String getIssuerUri() {
		return issuerUri;
	}

	public void setIssuerUri(String issuerUri) {
		this.issuerUri = issuerUri;
	}

	@Override
	public String toString() {
		return "KeycloakProperties[serverUrlConfigured=" + (serverUrl != null && !serverUrl.isBlank())
				+ ", realmConfigured=" + (realm != null && !realm.isBlank())
				+ ", clientIdConfigured=" + (clientId != null && !clientId.isBlank())
				+ ", issuerUriConfigured=" + (issuerUri != null && !issuerUri.isBlank()) + "]";
	}
}
