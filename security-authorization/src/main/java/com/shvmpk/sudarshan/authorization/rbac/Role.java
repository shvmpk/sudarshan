package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable application-defined role identity with trusted provenance.
 *
 * <p>
 * No role names are predefined by the framework. Narrow tenant or permission scoping is
 * carried by the surrounding models.
 * </p>
 */
public final class Role {

	private final String name;

	private final RoleScope scope;

	private final Optional<String> clientId;

	private Role(String name, RoleScope scope, Optional<String> clientId) {
		this.name = ImmutableData.requireText(name, "role", 512);
		this.scope = Objects.requireNonNull(scope, "scope must not be null");
		this.clientId = Objects.requireNonNull(clientId, "clientId must not be null");
		if (scope == RoleScope.CLIENT) {
			if (this.clientId.isEmpty()) {
				throw new IllegalArgumentException("clientId is required for client roles");
			}
			ImmutableData.requireText(this.clientId.get(), "clientId", 512);
		}
		else if (this.clientId.isPresent()) {
			throw new IllegalArgumentException("clientId is only valid for client roles");
		}
	}

	/**
	 * Creates a realm role.
	 * @param name role name
	 * @return realm role
	 */
	public static Role realm(String name) {
		return new Role(name, RoleScope.REALM, Optional.empty());
	}

	/**
	 * Creates a client role.
	 * @param clientId configured client identifier
	 * @param name role name
	 * @return client role
	 */
	public static Role client(String clientId, String name) {
		Objects.requireNonNull(clientId, "clientId must not be null");
		return new Role(name, RoleScope.CLIENT, Optional.of(ImmutableData.requireText(clientId, "clientId", 512)));
	}

	/**
	 * Creates a role from an explicitly configured trusted source.
	 * @param name role name
	 * @return configured role
	 */
	public static Role configured(String name) {
		return new Role(name, RoleScope.CONFIGURED, Optional.empty());
	}

	/**
	 * Creates a role from an explicitly configured trusted source.
	 * @param name role name
	 * @return configured role
	 */
	public static Role of(String name) {
		return configured(name);
	}

	public String name() {
		return name;
	}

	public RoleScope scope() {
		return scope;
	}

	public Optional<String> clientId() {
		return clientId;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof Role that)) {
			return false;
		}
		return name.equals(that.name) && scope == that.scope && clientId.equals(that.clientId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, scope, clientId);
	}

	@Override
	public String toString() {
		return "Role[name=" + name + ", scope=" + scope + ", clientId=" + clientId.orElse("none") + "]";
	}

}
