package com.shvmpk.sudarshan.keycloak.federation;

/**
 * External identity-provider types brokered centrally by Keycloak. Sudarshan never
 * couples directly to individual provider SDKs.
 */
public enum IdentityProviderType {

	OIDC, SAML, LDAP, ACTIVE_DIRECTORY, GOOGLE, MICROSOFT_ENTRA_ID

}
