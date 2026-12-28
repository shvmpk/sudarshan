package com.shvmpk.sudarshan.autoconfigure.identity.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * HTTP payload for creating or replacing an identity-provider user profile.
 *
 * @param username unique username
 * @param email optional email address
 * @param firstName optional given name
 * @param lastName optional family name
 * @param emailVerified whether the email address is verified; defaults to false when
 * absent
 */
public record UserProfilePayload(@NotBlank @Size(max = 255) String username, @Size(max = 320) String email,
		@Size(max = 255) String firstName, @Size(max = 255) String lastName, Boolean emailVerified) {
}
