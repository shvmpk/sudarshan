package com.shvmpk.sudarshan.integration.support;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Shared safe test configuration values. These are non-production fixtures
 * using reserved {@code .test} hosts and contain no real credentials.
 */
public final class SudarshanTestProperties {

	public static final String KEYCLOAK_SERVER_URL_PROPERTY = "enterprise.security.keycloak.server-url";

	public static final String KEYCLOAK_REALM_PROPERTY = "enterprise.security.keycloak.realm";

	public static final String KEYCLOAK_CLIENT_ID_PROPERTY = "enterprise.security.keycloak.client-id";

	public static final String KEYCLOAK_ISSUER_URI_PROPERTY = "enterprise.security.keycloak.issuer-uri";

	public static final String KEYCLOAK_SERVER_URL = "https://keycloak.example.test";

	public static final String KEYCLOAK_REALM = "customer-realm";

	public static final String KEYCLOAK_CLIENT_ID = "customer-api";

	public static final String KEYCLOAK_ISSUER_URI = KEYCLOAK_SERVER_URL + "/realms/" + KEYCLOAK_REALM;

	private SudarshanTestProperties() {
	}

	/**
	 * Returns base Basic keycloak connection properties as Spring property
	 * strings.
	 *
	 * @return property strings suitable for {@code withPropertyValues}
	 */
	public static String[] baseKeycloakProperties() {
		return new String[] {
				KEYCLOAK_SERVER_URL_PROPERTY + "=" + KEYCLOAK_SERVER_URL,
				KEYCLOAK_REALM_PROPERTY + "=" + KEYCLOAK_REALM,
				KEYCLOAK_CLIENT_ID_PROPERTY + "=" + KEYCLOAK_CLIENT_ID,
				KEYCLOAK_ISSUER_URI_PROPERTY + "=" + KEYCLOAK_ISSUER_URI };
	}

	/**
	 * Returns base Basic keycloak connection properties as an immutable map.
	 *
	 * @return immutable property map
	 */
	public static Map<String, Object> baseKeycloakMap() {
		Map<String, Object> properties = new LinkedHashMap<>();
		properties.put(KEYCLOAK_SERVER_URL_PROPERTY, KEYCLOAK_SERVER_URL);
		properties.put(KEYCLOAK_REALM_PROPERTY, KEYCLOAK_REALM);
		properties.put(KEYCLOAK_CLIENT_ID_PROPERTY, KEYCLOAK_CLIENT_ID);
		properties.put(KEYCLOAK_ISSUER_URI_PROPERTY, KEYCLOAK_ISSUER_URI);
		return Collections.unmodifiableMap(properties);
	}

}
