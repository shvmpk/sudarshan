package com.shvmpk.sudarshan.core.authorization;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Application-defined permission identifier.
 *
 * @param name permission name
 */
public record Permission(String name) {

	public Permission {
		name = ImmutableData.requireText(name, "permission", 512);
	}

	public static Permission of(String name) {
		return new Permission(name);
	}
}
