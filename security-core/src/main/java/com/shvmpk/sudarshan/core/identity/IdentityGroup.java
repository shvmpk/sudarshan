package com.shvmpk.sudarshan.core.identity;

/**
 * Immutable identity-provider group reference.
 *
 * @param id group identifier
 * @param name group name
 * @param path full hierarchical group path starting with {@code /}
 */
public record IdentityGroup(String id, String name, String path) {

	public IdentityGroup {
		id = IdentityValidation.requireText(id, "id", 255);
		name = IdentityValidation.requireGroupName(name, "name");
		path = IdentityValidation.requireGroupPath(path, "path");
	}

	@Override
	public String toString() {
		return "IdentityGroup[id=<redacted>, name=" + name + ", path=" + path + "]";
	}

}
