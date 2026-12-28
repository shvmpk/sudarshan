package com.shvmpk.sudarshan.keycloak.jwt;

/**
 * Standard Keycloak JWT claim names used by the Keycloak claim converters.
 */
public final class KeycloakClaimNames {

	public static final String REALM_ACCESS = "realm_access";

	public static final String RESOURCE_ACCESS = "resource_access";

	public static final String ROLES = "roles";

	public static final String GROUPS = "groups";

	public static final String AUTHORIZED_PARTY = "azp";

	public static final String TOKEN_TYPE = "typ";

	private KeycloakClaimNames() {
	}

}
