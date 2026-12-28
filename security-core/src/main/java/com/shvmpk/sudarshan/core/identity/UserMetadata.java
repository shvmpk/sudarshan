package com.shvmpk.sudarshan.core.identity;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Immutable identity-provider user metadata.
 *
 * <p>
 * Attributes are copied defensively so mutation of caller collections never changes this
 * value. Attribute contents are counted instead of printed by {@link #toString()} to
 * avoid leaking personal data to logs.
 * </p>
 *
 * @param attributes provider-managed attributes keyed by attribute name
 * @param requiredActions required actions that still apply to the user
 */
public record UserMetadata(Map<String, List<String>> attributes, Set<String> requiredActions) {

	public UserMetadata {
		attributes = IdentityValidation.freezeAttributes(attributes);
		requiredActions = IdentityValidation.freezeTokens(requiredActions, "requiredActions", 32);
	}

	public static UserMetadata empty() {
		return new UserMetadata(Map.of(), Set.of());
	}

	public static UserMetadata ofAttributes(Map<String, List<String>> attributes) {
		return new UserMetadata(attributes, Set.of());
	}

	@Override
	public String toString() {
		return "UserMetadata[attributes=" + attributes.size() + ", requiredActions=" + requiredActions.size() + "]";
	}

}
