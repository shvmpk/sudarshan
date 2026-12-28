package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable role requirement checked against effective roles.
 *
 * <p>
 * A requirement may be provenance-agnostic ({@link #role(String)}) or restricted to a
 * realm role, a specific client role, or a configured role. An optional tenant restricts
 * the requirement to that tenant context.
 * </p>
 */
public final class RoleRequirement {

	private final String name;

	private final Optional<RoleScope> scope;

	private final Optional<String> clientId;

	private final Optional<TenantContext> tenant;

	private RoleRequirement(String name, RoleScope scope, String clientId, TenantContext tenant) {
		this.name = ImmutableData.requireText(name, "role", 512);
		this.scope = Optional.ofNullable(scope);
		if (scope == RoleScope.CLIENT) {
			ImmutableData.requireText(clientId, "clientId", 512);
			this.clientId = Optional.of(clientId);
		}
		else {
			if (clientId != null) {
				throw new IllegalArgumentException("clientId is only valid for client role requirements");
			}
			this.clientId = Optional.empty();
		}
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Requires a role with any provenance.
	 * @param role role name
	 * @return role requirement
	 */
	public static RoleRequirement role(String role) {
		return new RoleRequirement(role, null, null, null);
	}

	/**
	 * Requires a realm role.
	 * @param role role name
	 * @return role requirement
	 */
	public static RoleRequirement realm(String role) {
		return new RoleRequirement(role, RoleScope.REALM, null, null);
	}

	/**
	 * Requires a client role for the given client identifier.
	 * @param clientId client identifier
	 * @param role role name
	 * @return role requirement
	 */
	public static RoleRequirement client(String clientId, String role) {
		Objects.requireNonNull(clientId, "clientId must not be null");
		return new RoleRequirement(role, RoleScope.CLIENT, clientId, null);
	}

	/**
	 * Requires a role from an explicitly configured trusted source.
	 * @param role role name
	 * @return role requirement
	 */
	public static RoleRequirement configured(String role) {
		return new RoleRequirement(role, RoleScope.CONFIGURED, null, null);
	}

	/**
	 * Requires exactly the supplied role identity.
	 * @param role role identity
	 * @return role requirement
	 */
	public static RoleRequirement of(Role role) {
		Objects.requireNonNull(role, "role must not be null");
		return new RoleRequirement(role.name(), role.scope(), role.clientId().orElse(null), null);
	}

	/**
	 * Returns a requirement restricted to the supplied tenant context.
	 * @param tenant tenant context
	 * @return tenant-scoped requirement
	 */
	public RoleRequirement atTenant(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new RoleRequirement(this.name, this.scope.orElse(null), this.clientId.orElse(null), tenant);
	}

	public String name() {
		return name;
	}

	public Optional<RoleScope> scope() {
		return scope;
	}

	public Optional<String> clientId() {
		return clientId;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	/**
	 * Returns whether the supplied concrete role satisfies this requirement, excluding
	 * tenant checks.
	 * @param role concrete role
	 * @return true when name and provenance match
	 */
	public boolean matches(Role role) {
		Objects.requireNonNull(role, "role must not be null");
		if (!name.equals(role.name())) {
			return false;
		}
		if (scope.isEmpty()) {
			return true;
		}
		if (scope.get() != role.scope()) {
			return false;
		}
		return scope.get() != RoleScope.CLIENT || clientId.equals(role.clientId());
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof RoleRequirement that)) {
			return false;
		}
		return name.equals(that.name) && scope.equals(that.scope) && clientId.equals(that.clientId)
				&& tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, scope, clientId, tenant);
	}

	@Override
	public String toString() {
		return "RoleRequirement[name=" + name + ", scope=" + scope.map(Enum::name).orElse("ANY") + ", clientId="
				+ clientId.orElse("none") + ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
