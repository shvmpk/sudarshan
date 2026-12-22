package com.shvmpk.sudarshan.core.identity;

import java.util.Optional;

/**
 * Immutable request to create a group in the identity provider.
 *
 * @param name group name
 * @param parentGroupId optional parent group identifier
 */
public record GroupDefinition(String name, Optional<String> parentGroupId) {

	public GroupDefinition {
		name = IdentityValidation.requireGroupName(name, "name");
		parentGroupId = IdentityValidation.requireOptionalText(parentGroupId, "parentGroupId", 255);
	}

	public GroupDefinition(String name) {
		this(name, Optional.empty());
	}

	@Override
	public String toString() {
		return "GroupDefinition[name=" + name + ", parentConfigured=" + parentGroupId.isPresent() + "]";
	}

}
