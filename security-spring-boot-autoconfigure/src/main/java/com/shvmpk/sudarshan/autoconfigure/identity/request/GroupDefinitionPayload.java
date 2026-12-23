package com.shvmpk.sudarshan.autoconfigure.identity.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * HTTP payload for creating an identity-provider group.
 *
 * @param name group name
 * @param parentGroupId optional parent group identifier
 */
public record GroupDefinitionPayload(@NotBlank @Size(max = 255) String name,
		@Size(max = 255) String parentGroupId) {
}
