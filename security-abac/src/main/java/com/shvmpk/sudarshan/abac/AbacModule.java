package com.shvmpk.sudarshan.abac;

/**
 * Marker class published by the ABAC module.
 *
 * <p>
 * Startup validation checks for this class by name before loading optional ABAC feature
 * classes, so missing-module failures stay actionable and never surface as
 * {@code NoClassDefFoundError}.
 * </p>
 */
public final class AbacModule {

	private AbacModule() {
	}

}
