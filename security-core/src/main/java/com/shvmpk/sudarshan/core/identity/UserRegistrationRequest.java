package com.shvmpk.sudarshan.core.identity;

import java.util.Objects;

/**
 * Immutable request to register a new user in the identity provider.
 *
 * @param profile user profile to create
 * @param enabled initial account enabled state
 * @param metadata initial attributes and required actions
 */
public record UserRegistrationRequest(UserProfile profile, boolean enabled, UserMetadata metadata) {

	public UserRegistrationRequest {
		profile = Objects.requireNonNull(profile, "profile must not be null");
		metadata = Objects.requireNonNull(metadata, "metadata must not be null");
	}

	public UserRegistrationRequest(UserProfile profile, boolean enabled) {
		this(profile, enabled, UserMetadata.empty());
	}

	public static UserRegistrationRequest of(UserProfile profile) {
		return new UserRegistrationRequest(profile, true, UserMetadata.empty());
	}

	@Override
	public String toString() {
		return "UserRegistrationRequest[profile=" + profile + ", enabled=" + enabled
				+ ", metadata=" + metadata + "]";
	}

}
