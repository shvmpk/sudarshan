package com.shvmpk.sudarshan.keycloak.sso;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.oauth2.PkceParameters;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderConfig;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;

/**
 * Builds validated Keycloak Single Sign-On (Authorization Code + PKCE + optional
 * {@code kc_idp_hint}) and RP-Initiated Single Logout URIs.
 *
 * <p>
 * Rejects open redirects against an explicit allowlist of redirect origins and never
 * accepts passwords or implicit grants.
 * </p>
 */
public final class KeycloakSsoService {

	private final URI realmIssuerUri;

	private final String clientId;

	private final Set<String> allowedRedirectOrigins;

	private final IdentityProviderRegistry idpRegistry;

	public KeycloakSsoService(String serverUrl, String realm, String clientId, Set<String> allowedRedirectOrigins,
			IdentityProviderRegistry idpRegistry) {
		Objects.requireNonNull(serverUrl, "serverUrl must not be null");
		Objects.requireNonNull(realm, "realm must not be null");
		Objects.requireNonNull(clientId, "clientId must not be null");
		Objects.requireNonNull(allowedRedirectOrigins, "allowedRedirectOrigins must not be null");
		String base = serverUrl.trim().endsWith("/") ? serverUrl.trim().substring(0, serverUrl.trim().length() - 1)
				: serverUrl.trim();
		this.realmIssuerUri = URI.create(base + "/realms/" + realm.trim());
		this.clientId = clientId.trim();
		this.allowedRedirectOrigins = Set.copyOf(allowedRedirectOrigins);
		this.idpRegistry = idpRegistry;
	}

	/**
	 * Builds an Authorization Code + PKCE S256 SSO login URI, optionally brokering
	 * straight to a tenant-authorized Keycloak IdP alias.
	 */
	public URI buildLoginUri(String redirectUri, String scope, String state, String nonce, PkceParameters pkce,
			Optional<String> idpAlias, Optional<String> tenantId, Optional<String> acrValues,
			Optional<Integer> maxAgeSeconds) {
		URI validRedirect = validateRedirectUri(redirectUri);
		Objects.requireNonNull(pkce, "pkce must not be null");
		StringBuilder uri = new StringBuilder(this.realmIssuerUri.toString()).append("/protocol/openid-connect/auth")
			.append("?response_type=code")
			.append("&client_id=")
			.append(encode(this.clientId))
			.append("&redirect_uri=")
			.append(encode(validRedirect.toString()))
			.append("&scope=")
			.append(encode((scope == null || scope.isBlank()) ? "openid" : scope))
			.append("&state=")
			.append(encode(requireNonBlank(state, "state")))
			.append("&nonce=")
			.append(encode(requireNonBlank(nonce, "nonce")))
			.append("&code_challenge=")
			.append(encode(pkce.codeChallenge()))
			.append("&code_challenge_method=")
			.append(encode(pkce.codeChallengeMethod()));
		if (idpAlias != null && idpAlias.isPresent()) {
			if (this.idpRegistry == null) {
				throw new SudarshanException(SecurityErrorCode.CONFIGURATION_ERROR);
			}
			IdentityProviderConfig provider = this.idpRegistry.requireForTenant(idpAlias.get(), tenantId);
			uri.append("&kc_idp_hint=").append(encode(provider.alias()));
		}
		if (acrValues != null && acrValues.isPresent() && !acrValues.get().isBlank()) {
			uri.append("&acr_values=").append(encode(acrValues.get()));
		}
		if (maxAgeSeconds != null && maxAgeSeconds.isPresent() && maxAgeSeconds.get() >= 0) {
			uri.append("&max_age=").append(maxAgeSeconds.get());
		}
		return URI.create(uri.toString());
	}

	/**
	 * Builds a validated OIDC RP-Initiated Single Logout URI.
	 */
	public URI buildSingleLogoutUri(String postLogoutRedirectUri, Optional<String> idTokenHint) {
		URI validRedirect = validateRedirectUri(postLogoutRedirectUri);
		StringBuilder uri = new StringBuilder(this.realmIssuerUri.toString()).append("/protocol/openid-connect/logout")
			.append("?client_id=")
			.append(encode(this.clientId))
			.append("&post_logout_redirect_uri=")
			.append(encode(validRedirect.toString()));
		if (idTokenHint != null && idTokenHint.isPresent() && !idTokenHint.get().isBlank()) {
			uri.append("&id_token_hint=").append(encode(idTokenHint.get()));
		}
		return URI.create(uri.toString());
	}

	private URI validateRedirectUri(String redirectUri) {
		if (redirectUri == null || redirectUri.isBlank()) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		URI uri;
		try {
			uri = URI.create(redirectUri.trim());
		}
		catch (IllegalArgumentException failure) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST, failure);
		}
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		String origin = scheme.toLowerCase() + "://" + uri.getHost().toLowerCase()
				+ (uri.getPort() > 0 ? ":" + uri.getPort() : "");
		if (!this.allowedRedirectOrigins.contains(origin)) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		return uri;
	}

	private static String requireNonBlank(String value, String name) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(name + " must not be blank");
		}
		return value;
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

}
