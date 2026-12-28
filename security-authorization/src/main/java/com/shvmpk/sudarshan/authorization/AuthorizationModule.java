package com.shvmpk.sudarshan.authorization;

/**
 * Marker class published by the authorization module.
 *
 * <p>
 * Startup validation checks for this class by name before loading optional authorization
 * feature classes, so missing-module failures stay actionable and never surface as
 * {@code NoClassDefFoundError}.
 * </p>
 */
public final class AuthorizationModule {

	private AuthorizationModule() {
	}

}
