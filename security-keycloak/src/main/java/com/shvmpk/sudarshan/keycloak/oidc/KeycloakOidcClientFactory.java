package com.shvmpk.sudarshan.keycloak.oidc;

import java.net.URI;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientAuthenticationMethod;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OidcDiscoveryMetadata;

/**
 * Factory creating {@link OAuth2ClientRegistration} instances from Keycloak
 * realm discovery metadata or canonical realm URLs.
 */
public final class KeycloakOidcClientFactory {

	private static final String OIDC_PATH = "/protocol/openid-connect";

	private KeycloakOidcClientFactory() {
	}

	public static OAuth2ClientRegistration publicClient(String registrationId, OidcDiscoveryMetadata metadata,
			String clientId, Set<String> scopes) {
		Objects.requireNonNull(metadata, "metadata must not be null");
		return new OAuth2ClientRegistration(
				registrationId,
				URI.create(metadata.issuer()),
				metadata.authorizationEndpoint(),
				metadata.tokenEndpoint(),
				metadata.revocationEndpoint().orElse(null),
				metadata.endSessionEndpoint().orElse(null),
				clientId,
				null,
				OAuth2ClientAuthenticationMethod.NONE,
				scopes);
	}

	public static OAuth2ClientRegistration confidentialClient(String registrationId, OidcDiscoveryMetadata metadata,
			String clientId, String clientSecret, OAuth2ClientAuthenticationMethod authMethod, Set<String> scopes) {
		Objects.requireNonNull(metadata, "metadata must not be null");
		if (authMethod == OAuth2ClientAuthenticationMethod.NONE) {
			throw new IllegalArgumentException("Confidential clients must use a secret-based authentication method");
		}
		return new OAuth2ClientRegistration(
				registrationId,
				URI.create(metadata.issuer()),
				metadata.authorizationEndpoint(),
				metadata.tokenEndpoint(),
				metadata.revocationEndpoint().orElse(null),
				metadata.endSessionEndpoint().orElse(null),
				clientId,
				clientSecret,
				authMethod,
				scopes);
	}

	/**
	 * Builds a registration using canonical Keycloak OIDC endpoint paths when
	 * discovery is deferred.
	 * @param registrationId logical registration name
	 * @param issuerUri Keycloak realm issuer URI
	 * @param clientId client identifier
	 * @param clientSecret client secret, or {@code null} for public clients
	 * @param authMethod client authentication method
	 * @param scopes requested scopes
	 * @return client registration
	 */
	public static OAuth2ClientRegistration fromIssuer(String registrationId, String issuerUri, String clientId,
			String clientSecret, OAuth2ClientAuthenticationMethod authMethod, Set<String> scopes) {
		String base = normalizeIssuer(issuerUri);
		String oidcBase = base + OIDC_PATH;
		return new OAuth2ClientRegistration(
				registrationId,
				URI.create(base),
				URI.create(oidcBase + "/auth"),
				URI.create(oidcBase + "/token"),
				URI.create(oidcBase + "/revoke"),
				URI.create(oidcBase + "/logout"),
				clientId,
				clientSecret,
				authMethod,
				scopes);
	}

	private static String normalizeIssuer(String issuerUri) {
		if (issuerUri == null || issuerUri.isBlank()) {
			throw new IllegalArgumentException("issuerUri must not be blank");
		}
		String trimmed = issuerUri.trim();
		while (trimmed.endsWith("/")) {
			trimmed = trimmed.substring(0, trimmed.length() - 1);
		}
		return trimmed;
	}

}
