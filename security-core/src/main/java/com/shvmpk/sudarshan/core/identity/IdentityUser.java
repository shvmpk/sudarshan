package com.shvmpk.sudarshan.core.identity;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Immutable aggregate of identity-provider user profile, metadata, and account
 * state.
 *
 * @param id identity-provider user identifier
 * @param profile user profile
 * @param enabled whether the account is active
 * @param metadata user attributes and required actions
 */
public record IdentityUser(String id, UserProfile profile, boolean enabled, UserMetadata metadata) {

	public IdentityUser {
		id = IdentityValidation.requireText(id, "id", 255);
		profile = Objects.requireNonNull(profile, "profile must not be null");
		metadata = Objects.requireNonNull(metadata, "metadata must not be null");
	}

	@Override
	public String toString() {
		return "IdentityUser[id=<redacted>, profile=" + profile + ", enabled=" + enabled
				+ ", metadata=" + metadata + "]";
	}

}
