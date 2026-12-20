package com.shvmpk.sudarshan.authentication.oauth2;

import java.util.Optional;

/**
 * Immutable OAuth 2.0 / OIDC token endpoint response.
 *
 * <p>All token values are unconditionally redacted from {@link #toString()} so
 * accidental logging never leaks bearer, refresh, or ID tokens.</p>
 */
public record OAuth2TokenResponse(
		String accessToken,
		String tokenType,
		long expiresInSeconds,
		Optional<String> refreshToken,
		Optional<String> idToken,
		Optional<String> scope) {

	public OAuth2TokenResponse {
		if (accessToken == null || accessToken.isBlank()) {
			throw new IllegalArgumentException("accessToken must not be blank");
		}
		if (tokenType == null || tokenType.isBlank()) {
			throw new IllegalArgumentException("tokenType must not be blank");
		}
		if (expiresInSeconds < 0L) {
			throw new IllegalArgumentException("expiresInSeconds must not be negative");
		}
		refreshToken = (refreshToken == null) ? Optional.empty() : refreshToken.filter(v -> !v.isBlank());
		idToken = (idToken == null) ? Optional.empty() : idToken.filter(v -> !v.isBlank());
		scope = (scope == null) ? Optional.empty() : scope.filter(v -> !v.isBlank());
	}

	@Override
	public String toString() {
		return "OAuth2TokenResponse[accessToken=<redacted>, tokenType=" + tokenType
				+ ", expiresInSeconds=" + expiresInSeconds
				+ ", refreshToken=" + (refreshToken.isPresent() ? "<redacted>" : "none")
				+ ", idToken=" + (idToken.isPresent() ? "<redacted>" : "none")
				+ ", scopePresent=" + scope.isPresent() + "]";
	}

}
