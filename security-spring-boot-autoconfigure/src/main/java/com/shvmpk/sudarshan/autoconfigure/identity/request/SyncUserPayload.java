package com.shvmpk.sudarshan.autoconfigure.identity.request;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;

/**
 * HTTP payload for synchronizing authoritative user master data into the
 * identity provider.
 *
 * @param profile desired profile and username lookup key
 * @param enabled desired account enabled state; defaults to enabled when absent
 * @param metadata desired attributes and required actions
 */
public record SyncUserPayload(@NotNull @Valid UserProfilePayload profile, Boolean enabled,
		@Valid UserMetadataPayload metadata) {
}
