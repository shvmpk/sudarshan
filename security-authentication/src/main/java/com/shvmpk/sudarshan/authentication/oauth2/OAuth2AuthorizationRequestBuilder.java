package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.StringJoiner;

/**
 * Builds RFC 6749 + RFC 7636 Authorization Code requests with mandatory PKCE
 * ({@code S256}), cryptographic {@code state}, and OIDC {@code nonce}.
 *
 * <p>
 * Implicit ({@code response_type=token}) and legacy password grants are intentionally
 * unsupported.
 * </p>
 */
public final class OAuth2AuthorizationRequestBuilder {

	private static final SecureRandom SECURE_RANDOM = new SecureRandom();

	private OAuth2AuthorizationRequestBuilder() {
	}

	/**
	 * Builds a standards-compliant Authorization Code + PKCE request URL.
	 * @param registration client registration containing {@code authorizationEndpoint}
	 * @param redirectUri callback redirect URI
	 * @return authorization request URI and generated CSRF/PKCE state
	 */
	public static OAuth2AuthorizationRequest build(OAuth2ClientRegistration registration, URI redirectUri) {
		return build(registration, redirectUri, PkceParameters.generate(), randomToken(), randomToken());
	}

	static OAuth2AuthorizationRequest build(OAuth2ClientRegistration registration, URI redirectUri, PkceParameters pkce,
			String state, String nonce) {
		Objects.requireNonNull(registration, "registration must not be null");
		if (registration.authorizationEndpoint() == null) {
			throw new IllegalArgumentException("registration must configure authorizationEndpoint");
		}
		Objects.requireNonNull(redirectUri, "redirectUri must not be null");
		String scheme = redirectUri.getScheme();
		if (!redirectUri.isAbsolute() || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))
				|| redirectUri.getHost() == null || redirectUri.getRawUserInfo() != null
				|| redirectUri.getRawFragment() != null) {
			throw new IllegalArgumentException(
					"redirectUri must be an absolute http(s) URI without credentials or fragment");
		}
		Objects.requireNonNull(pkce, "pkce must not be null");
		if (state == null || state.isBlank() || nonce == null || nonce.isBlank()) {
			throw new IllegalArgumentException("state and nonce must not be blank");
		}

		Map<String, String> params = new LinkedHashMap<>();
		params.put("response_type", "code");
		params.put("client_id", registration.clientId());
		params.put("redirect_uri", redirectUri.toString());
		if (!registration.scopes().isEmpty()) {
			params.put("scope", String.join(" ", registration.scopes()));
		}
		params.put("state", state);
		params.put("nonce", nonce);
		params.put("code_challenge", pkce.codeChallenge());
		params.put("code_challenge_method", pkce.codeChallengeMethod());

		String endpoint = registration.authorizationEndpoint().toString();
		String separator = endpoint.contains("?") ? "&" : "?";
		StringJoiner joiner = new StringJoiner("&");
		params.forEach((key, value) -> joiner.add(encode(key) + "=" + encode(value)));
		URI authorizationUri = URI.create(endpoint + separator + joiner);
		return new OAuth2AuthorizationRequest(authorizationUri, state, nonce, pkce);
	}

	private static String randomToken() {
		byte[] bytes = new byte[32];
		SECURE_RANDOM.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

}
