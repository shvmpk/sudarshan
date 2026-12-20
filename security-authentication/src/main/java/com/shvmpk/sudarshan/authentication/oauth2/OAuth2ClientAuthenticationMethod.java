package com.shvmpk.sudarshan.authentication.oauth2;

/**
 * Supported OAuth 2.0 client authentication methods.
 */
public enum OAuth2ClientAuthenticationMethod {

	/** Public client with no secret; requires PKCE ({@code S256}). */
	NONE,

	/** Confidential client authenticating via HTTP Basic header. */
	CLIENT_SECRET_BASIC,

	/** Confidential client authenticating via form body parameters. */
	CLIENT_SECRET_POST

}
