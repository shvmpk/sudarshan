package com.shvmpk.sudarshan.keycloak.authorization;

import java.util.Optional;

/**
 * Supplies the authenticated subject's bearer access token to Keycloak Authorization
 * Services (UMA ticket evaluation) without persisting raw tokens inside authorization
 * requests or audit events.
 */
@FunctionalInterface
public interface SubjectAccessTokenProvider {

	/**
	 * Returns the current subject's bearer access token when available.
	 * @return optional raw bearer token
	 */
	Optional<String> currentAccessToken();

}
