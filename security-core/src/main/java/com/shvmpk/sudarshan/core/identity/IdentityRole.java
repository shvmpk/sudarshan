package com.shvmpk.sudarshan.core.identity;

import java.util.Optional;

/**
 * Immutable identity-provider role reference.
 *
 * @param id identity-provider role identifier
 * @param name role name
 * @param clientId optional client identifier for client roles; empty for realm
 * roles
 */
public record IdentityRole(String id, String name, Optional<String> clientId) {

	public IdentityRole {
		id = IdentityValidation.requireText(id, "id", 255);
		name = IdentityValidation.requireText(name, "name", 255);
		clientId = IdentityValidation.requireOptionalText(clientId, "clientId", 255);
	}

	public static IdentityRole realm(String id, String name) {
		return new IdentityRole(id, name, Optional.empty());
	}

	public static IdentityRole client(String id, String name, String clientId) {
		return new IdentityRole(id, name, Optional.of(clientId));
	}

	public boolean isClientRole() {
		return clientId.isPresent();
	}

	@Override
	public String toString() {
		return "IdentityRole[id=<redacted>, name=" + name
				+ ", clientId=" + clientId.orElse("realm") + "]";
	}

}
