package com.shvmpk.sudarshan.core.identity;

import java.util.Objects;
import java.util.Optional;

/**
 * Immutable user profile fields managed in the identity provider.
 *
 * <p>
 * Profile values are never exposed by {@link #toString()}. Applications keep
 * business-specific profile data outside the framework while identity credentials and
 * master data remain in Keycloak.
 * </p>
 *
 * @param username unique username
 * @param email optional email address
 * @param firstName optional given name
 * @param lastName optional family name
 * @param emailVerified whether the email address is verified
 */
public record UserProfile(String username, Optional<String> email, Optional<String> firstName,
		Optional<String> lastName, boolean emailVerified) {

	public UserProfile {
		username = IdentityValidation.requireText(username, "username", 255);
		email = IdentityValidation.requireOptionalText(email, "email", 320);
		firstName = IdentityValidation.requireOptionalText(firstName, "firstName", 255);
		lastName = IdentityValidation.requireOptionalText(lastName, "lastName", 255);
	}

	public static UserProfile of(String username) {
		return new UserProfile(username, Optional.empty(), Optional.empty(), Optional.empty(), false);
	}

	@Override
	public String toString() {
		return "UserProfile[username=<redacted>, emailPresent=" + email.isPresent() + ", firstNamePresent="
				+ firstName.isPresent() + ", lastNamePresent=" + lastName.isPresent() + ", emailVerified="
				+ emailVerified + "]";
	}

}
