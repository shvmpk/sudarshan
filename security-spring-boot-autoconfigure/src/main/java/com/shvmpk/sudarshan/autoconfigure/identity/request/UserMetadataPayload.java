package com.shvmpk.sudarshan.autoconfigure.identity.request;

import java.util.List;
import java.util.Map;
import java.util.Set;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * HTTP payload for identity-provider user attributes and required actions.
 *
 * @param attributes provider-managed attributes
 * @param requiredActions required actions that still apply to the user
 */
public record UserMetadataPayload(
		@Size(max = 256) Map<@NotBlank @Size(max = 255) String, List<@NotNull @Size(max = 4096) String>> attributes,
		@Size(max = 32) Set<@NotBlank @Size(max = 128) String> requiredActions) {
}
