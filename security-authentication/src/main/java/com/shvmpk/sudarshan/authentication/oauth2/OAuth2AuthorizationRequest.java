package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;

/**
 * Built Authorization Code + PKCE request artifacts.
 *
 * <p>
 * Sensitive values ({@code state}, {@code nonce}, and PKCE verifier) are redacted from
 * {@link #toString()}.
 * </p>
 */
public record OAuth2AuthorizationRequest(URI authorizationUri, String state, String nonce,
		PkceParameters pkceParameters) {

	@Override
	public String toString() {
		return "OAuth2AuthorizationRequest[authorizationUriConfigured=" + (authorizationUri != null)
				+ ", state=<redacted>, nonce=<redacted>, pkce=" + pkceParameters + "]";
	}

}
