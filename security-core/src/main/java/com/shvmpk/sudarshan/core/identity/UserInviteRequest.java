package com.shvmpk.sudarshan.core.identity;

import java.net.URI;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Immutable request to deliver an identity-provider invitation or required actions email
 * to a user.
 *
 * <p>
 * Credentials are never supplied to or transported by this request. The identity provider
 * generates and delivers any required action links.
 * </p>
 *
 * @param actions required action aliases to execute
 * @param redirectUri optional absolute http(s) redirect URI; requires a client identifier
 * @param clientId optional client identifier used to validate the redirect URI
 */
public record UserInviteRequest(Set<String> actions, Optional<URI> redirectUri, Optional<String> clientId) {

	/** Default actions for an invitation: set a password and verify email. */
	public static final Set<String> DEFAULT_ACTIONS = Set.of("UPDATE_PASSWORD", "VERIFY_EMAIL");

	public UserInviteRequest {
		actions = IdentityValidation.freezeTokens(actions, "actions", 20);
		if (actions.isEmpty()) {
			throw new IllegalArgumentException("actions must not be empty");
		}
		redirectUri = IdentityValidation.requireOptionalHttpUri(redirectUri, "redirectUri");
		clientId = IdentityValidation.requireOptionalText(clientId, "clientId", 255);
		if (redirectUri.isPresent() && clientId.isEmpty()) {
			throw new IllegalArgumentException("clientId is required when redirectUri is present");
		}
	}

	public UserInviteRequest(Set<String> actions) {
		this(actions, Optional.empty(), Optional.empty());
	}

	public static UserInviteRequest defaults() {
		return new UserInviteRequest(DEFAULT_ACTIONS, Optional.empty(), Optional.empty());
	}

	@Override
	public String toString() {
		return "UserInviteRequest[actions=" + actions.size() + ", redirectUriConfigured=" + redirectUri.isPresent()
				+ ", clientIdConfigured=" + clientId.isPresent() + "]";
	}

}
