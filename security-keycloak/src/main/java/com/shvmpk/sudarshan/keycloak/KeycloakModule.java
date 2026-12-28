package com.shvmpk.sudarshan.keycloak;

/**
 * Marker class published by the Keycloak integration module.
 *
 * <p>
 * Startup validation checks for this class by name before loading optional
 * Keycloak-backed feature classes, so missing-module failures stay actionable and never
 * surface as {@code NoClassDefFoundError}.
 * </p>
 */
public final class KeycloakModule {

	private KeycloakModule() {
	}

}
