package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Keycloak connection settings bound from {@code enterprise.security.keycloak.*}.
 *
 * <p>
 * No server URL, realm, client identifier, or issuer is hardcoded. Values may be supplied
 * through YAML, environment variables, or placeholders backed by an external secret
 * manager. Additional realm/client registrations under {@code clients} let one resource
 * server validate tokens from multiple realms or clients; each entry is validated when
 * present.
 * </p>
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
	 * Expected token issuer URI. Discovery/JWK resolution uses this configured issuer; it
	 * is never hardcoded.
	 */
	@NotBlank(groups = ValidationGroups.Basic.class, message = ValidationMessages.KEYCLOAK_ISSUER_URI_REQUIRED)
	private String issuerUri;

	/**
	 * Additional realm/client registrations accepted by this resource server. Empty by
	 * default; the primary settings above are always registered.
	 */
	private List<Client> clients = new ArrayList<>();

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

	public List<Client> getClients() {
		return Collections.unmodifiableList(clients);
	}

	public void setClients(List<Client> clients) {
		this.clients = (clients == null) ? new ArrayList<>() : new ArrayList<>(clients);
	}

	@Override
	public String toString() {
		return "KeycloakProperties[serverUrlConfigured=" + (serverUrl != null && !serverUrl.isBlank())
				+ ", realmConfigured=" + (realm != null && !realm.isBlank()) + ", clientIdConfigured="
				+ (clientId != null && !clientId.isBlank()) + ", issuerUriConfigured="
				+ (issuerUri != null && !issuerUri.isBlank()) + ", additionalClients=" + clients.size() + "]";
	}

	/**
	 * Additional Keycloak realm/client registration.
	 */
	public static class Client {

		/**
		 * Realm name for this registration.
		 */
		private String realm;

		/**
		 * OAuth2/OIDC client identifier accepted for this registration.
		 */
		private String clientId;

		/**
		 * Expected token issuer URI for this realm.
		 */
		private String issuerUri;

		/**
		 * Optional explicit JWK Set URI for this realm. Falls back to
		 * {@code enterprise.security.jwt.jwk-set-uri} or issuer discovery.
		 */
		private String jwkSetUri;

		/**
		 * Accepted audiences for this registration. Empty falls back to
		 * {@code client-id}.
		 */
		private List<String> audiences = new ArrayList<>();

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

		public String getJwkSetUri() {
			return jwkSetUri;
		}

		public void setJwkSetUri(String jwkSetUri) {
			this.jwkSetUri = (jwkSetUri == null || jwkSetUri.isBlank()) ? null : jwkSetUri.trim();
		}

		public List<String> getAudiences() {
			return Collections.unmodifiableList(audiences);
		}

		public void setAudiences(List<String> audiences) {
			this.audiences = (audiences == null) ? new ArrayList<>() : new ArrayList<>(audiences);
		}

		@Override
		public String toString() {
			return "Client[realmConfigured=" + (realm != null && !realm.isBlank()) + ", clientIdConfigured="
					+ (clientId != null && !clientId.isBlank()) + ", issuerUriConfigured="
					+ (issuerUri != null && !issuerUri.isBlank()) + ", jwkSetUriConfigured="
					+ (jwkSetUri != null && !jwkSetUri.isBlank()) + ", audiences=" + audiences.size() + "]";
		}

	}

}
