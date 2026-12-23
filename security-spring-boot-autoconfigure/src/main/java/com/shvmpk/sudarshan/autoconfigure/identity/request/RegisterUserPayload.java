package com.shvmpk.sudarshan.autoconfigure.identity.request;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;

/**
 * HTTP payload for registering a new identity-provider user.
 *
 * @param profile desired user profile
 * @param enabled initial account enabled state; defaults to enabled when absent
 * @param metadata initial attributes and required actions
 */
public record RegisterUserPayload(@NotNull @Valid UserProfilePayload profile, Boolean enabled,
		@Valid UserMetadataPayload metadata) {
}
