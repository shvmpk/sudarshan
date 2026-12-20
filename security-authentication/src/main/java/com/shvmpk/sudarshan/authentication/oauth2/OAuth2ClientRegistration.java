package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable OAuth 2.0 / OIDC client registration for public or confidential
 * clients across one or more realms.
 *
 * <p>Client secrets are redacted from {@link #toString()}. Public clients
 * ({@link OAuth2ClientAuthenticationMethod#NONE}) must not carry a client
 * secret, while confidential clients must supply one.</p>
 */
public record OAuth2ClientRegistration(
		String registrationId,
		URI issuerUri,
		URI authorizationEndpoint,
		URI tokenEndpoint,
		URI revocationEndpoint,
		URI endSessionEndpoint,
		String clientId,
		String clientSecret,
		OAuth2ClientAuthenticationMethod authenticationMethod,
		Set<String> scopes) {

	public OAuth2ClientRegistration {
		registrationId = requireNonBlank(registrationId, "registrationId");
		issuerUri = requireHttpEndpoint(issuerUri, "issuerUri");
		tokenEndpoint = requireHttpEndpoint(tokenEndpoint, "tokenEndpoint");
		if (authorizationEndpoint != null) {
			requireHttpEndpoint(authorizationEndpoint, "authorizationEndpoint");
		}
		if (revocationEndpoint != null) {
			requireHttpEndpoint(revocationEndpoint, "revocationEndpoint");
		}
		if (endSessionEndpoint != null) {
			requireHttpEndpoint(endSessionEndpoint, "endSessionEndpoint");
		}
		clientId = requireNonBlank(clientId, "clientId");
		Objects.requireNonNull(authenticationMethod, "authenticationMethod must not be null");
		if (authenticationMethod == OAuth2ClientAuthenticationMethod.NONE) {
			if (clientSecret != null && !clientSecret.isBlank()) {
				throw new IllegalArgumentException("Public clients must not configure a clientSecret");
			}
			clientSecret = null;
		}
		else if (clientSecret == null || clientSecret.isBlank()) {
			throw new IllegalArgumentException("Confidential clients require a non-blank clientSecret");
		}
		scopes = (scopes == null) ? Set.of() : Set.copyOf(scopes);
		for (String scope : scopes) {
			if (scope == null || scope.isBlank()) {
				throw new IllegalArgumentException("OAuth2 scopes must not contain blank values");
			}
		}
	}

	public boolean isConfidential() {
		return authenticationMethod != OAuth2ClientAuthenticationMethod.NONE;
	}

	private static String requireNonBlank(String value, String field) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
		return value.trim();
	}

	private static URI requireHttpEndpoint(URI uri, String field) {
		Objects.requireNonNull(uri, field + " must not be null");
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getHost().isBlank()
				|| uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException(field + " must be an absolute http(s) URI without credentials or fragment");
		}
		return uri;
	}

	@Override
	public String toString() {
		return "OAuth2ClientRegistration[registrationId=" + registrationId
				+ ", issuerConfigured=" + (issuerUri != null)
				+ ", clientIdConfigured=" + (clientId != null)
				+ ", clientSecret=" + (clientSecret != null ? "<redacted>" : "none")
				+ ", authenticationMethod=" + authenticationMethod
				+ ", scopesCount=" + scopes.size() + "]";
	}

}
