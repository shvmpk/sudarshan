package com.shvmpk.sudarshan.core.identity;

import java.util.Set;

/**
 * Immutable snapshot of identity-provider account status.
 *
 * @param userId identity-provider user identifier
 * @param username user login name
 * @param enabled whether the account is active
 * @param emailVerified whether the email address is verified
 * @param requiredActions required actions that still apply to the user
 */
public record AccountStatus(String userId, String username, boolean enabled, boolean emailVerified,
		Set<String> requiredActions) {

	public AccountStatus {
		userId = IdentityValidation.requireText(userId, "userId", 255);
		username = IdentityValidation.requireText(username, "username", 255);
		requiredActions = IdentityValidation.freezeTokens(requiredActions, "requiredActions", 32);
	}

	@Override
	public String toString() {
		return "AccountStatus[userId=<redacted>, username=<redacted>, enabled=" + enabled
				+ ", emailVerified=" + emailVerified
				+ ", requiredActions=" + requiredActions.size() + "]";
	}

}
