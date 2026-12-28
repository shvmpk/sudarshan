package com.shvmpk.sudarshan.core.identity;

import java.util.Objects;

/**
 * Immutable request to synchronize authoritative user master data into the identity
 * provider.
 *
 * <p>
 * Synchronization creates the user when absent or updates the existing user found by
 * username. Role and group assignments are managed through their dedicated operations.
 * </p>
 *
 * @param profile desired profile and username lookup key
 * @param enabled desired account enabled state
 * @param metadata desired attributes and required actions
 */
public record IdentitySyncRequest(UserProfile profile, boolean enabled, UserMetadata metadata) {

	public IdentitySyncRequest {
		profile = Objects.requireNonNull(profile, "profile must not be null");
		metadata = Objects.requireNonNull(metadata, "metadata must not be null");
	}

	public IdentitySyncRequest(UserProfile profile, boolean enabled) {
		this(profile, enabled, UserMetadata.empty());
	}

	public static IdentitySyncRequest from(UserRegistrationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		return new IdentitySyncRequest(request.profile(), request.enabled(), request.metadata());
	}

	@Override
	public String toString() {
		return "IdentitySyncRequest[profile=" + profile + ", enabled=" + enabled + ", metadata=" + metadata + "]";
	}

}
