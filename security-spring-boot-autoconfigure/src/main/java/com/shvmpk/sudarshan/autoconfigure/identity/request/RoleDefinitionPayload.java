package com.shvmpk.sudarshan.autoconfigure.identity.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * HTTP payload for creating an identity-provider role.
 *
 * @param name role name
 * @param description optional role description
 */
public record RoleDefinitionPayload(@NotBlank @Size(max = 255) String name,
		@Size(max = 1024) String description) {
}
