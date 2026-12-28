package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;
import java.util.Set;

/**
 * Standards-based OAuth 2.0 / OIDC token and session client abstraction.
 *
 * <p>
 * Supports Authorization Code + PKCE, Client Credentials, Refresh Token, RFC 7009
 * revocation, and OIDC back-channel logout. Legacy insecure flows (implicit,
 * password/ROPC) are deliberately excluded.
 * </p>
 */
public interface OAuth2TokenClient {

	OAuth2TokenResponse exchangeAuthorizationCode(OAuth2ClientRegistration registration, String code, URI redirectUri,
			String codeVerifier);

	OAuth2TokenResponse clientCredentials(OAuth2ClientRegistration registration, Set<String> scopes);

	OAuth2TokenResponse refreshToken(OAuth2ClientRegistration registration, String refreshToken, Set<String> scopes);

	void revokeToken(OAuth2ClientRegistration registration, String token, String tokenTypeHint);

	void logout(OAuth2ClientRegistration registration, String refreshToken);

}
