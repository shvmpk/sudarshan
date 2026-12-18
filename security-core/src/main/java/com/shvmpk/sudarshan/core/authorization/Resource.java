package com.shvmpk.sudarshan.core.authorization;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Application-defined resource being accessed.
 *
 * @param type resource type or name
 * @param id optional resource instance identifier
 */
public record Resource(String type, Optional<String> id) {

	public Resource {
		type = ImmutableData.requireText(type, "resource type", 512);
		id = ImmutableData.requireOptionalText(Objects.requireNonNull(id, "resource id must not be null"),
				"resource id", 512);
	}

	public static Resource of(String type) {
		return new Resource(type, Optional.empty());
	}

	public static Resource of(String type, String id) {
		return new Resource(type, Optional.of(Objects.requireNonNull(id, "resource id must not be null")));
	}
}
