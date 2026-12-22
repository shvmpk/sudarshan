package com.shvmpk.sudarshan.core.identity;

import java.util.Optional;

/**
 * Immutable request to create a role in the identity provider.
 *
 * @param name role name
 * @param description optional role description
 */
public record RoleDefinition(String name, Optional<String> description) {

	public RoleDefinition {
		name = IdentityValidation.requireText(name, "name", 255);
		description = IdentityValidation.requireOptionalText(description, "description", 1024);
	}

	public RoleDefinition(String name) {
		this(name, Optional.empty());
	}

	@Override
	public String toString() {
		return "RoleDefinition[name=" + name + ", descriptionConfigured=" + description.isPresent() + "]";
	}

}
