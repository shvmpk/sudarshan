package com.shvmpk.sudarshan.autoconfigure.identity.request;

import java.util.Set;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

/**
 * HTTP payload requesting identity-provider required-actions email delivery.
 *
 * @param actions required actions to execute
 * @param redirectUri optional absolute http(s) redirect URI
 * @param clientId optional client identifier used to validate the redirect URI
 */
public record InviteUserPayload(@NotEmpty @Size(max = 20) Set<@NotBlank @Size(max = 128) String> actions,
		@Size(max = 2048) String redirectUri, @Size(max = 255) String clientId) {
}
