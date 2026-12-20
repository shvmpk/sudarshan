package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;
import java.util.Optional;

/**
 * Validated subset of OpenID Connect Discovery metadata.
 */
public record OidcDiscoveryMetadata(
		String issuer,
		URI authorizationEndpoint,
		URI tokenEndpoint,
		URI jwksUri,
		Optional<URI> revocationEndpoint,
		Optional<URI> endSessionEndpoint) {

	public OidcDiscoveryMetadata {
		if (issuer == null || issuer.isBlank()) {
			throw new IllegalArgumentException("issuer must not be blank");
		}
		if (authorizationEndpoint == null || tokenEndpoint == null || jwksUri == null) {
			throw new IllegalArgumentException("authorization, token, and jwks endpoints are required");
		}
		revocationEndpoint = (revocationEndpoint == null) ? Optional.empty() : revocationEndpoint;
		endSessionEndpoint = (endSessionEndpoint == null) ? Optional.empty() : endSessionEndpoint;
	}

}
