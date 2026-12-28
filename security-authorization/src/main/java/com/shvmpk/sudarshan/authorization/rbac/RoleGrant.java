package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable role assignment from a trusted role source with optional tenant scope.
 *
 * <p>
 * A tenant-scoped grant is only active when the authorization request carries the same
 * tenant. A grant without a tenant is globally active.
 * </p>
 */
public final class RoleGrant {

	private final Role role;

	private final Optional<TenantContext> tenant;

	private RoleGrant(Role role, TenantContext tenant) {
		this.role = Objects.requireNonNull(role, "role must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a globally active role grant.
	 * @param role role identity
	 * @return role grant
	 */
	public static RoleGrant of(Role role) {
		return new RoleGrant(role, null);
	}

	/**
	 * Creates a globally active realm role grant.
	 * @param role role name
	 * @return role grant
	 */
	public static RoleGrant realm(String role) {
		return new RoleGrant(Role.realm(role), null);
	}

	/**
	 * Creates a globally active client role grant.
	 * @param clientId client identifier
	 * @param role role name
	 * @return role grant
	 */
	public static RoleGrant client(String clientId, String role) {
		return new RoleGrant(Role.client(clientId, role), null);
	}

	/**
	 * Creates a globally active configured role grant.
	 * @param role role name
	 * @return role grant
	 */
	public static RoleGrant configured(String role) {
		return new RoleGrant(Role.configured(role), null);
	}

	/**
	 * Returns a grant scoped to the supplied tenant.
	 * @param tenant tenant context
	 * @return tenant-scoped role grant
	 */
	public RoleGrant atTenant(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new RoleGrant(this.role, tenant);
	}

	public Role role() {
		return role;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	/**
	 * Returns whether this grant is active for the request tenant.
	 * @param requestTenant optional request tenant
	 * @return true when global or matching the request tenant
	 */
	public boolean isActiveFor(Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		return tenant.isEmpty() || (requestTenant.isPresent() && tenant.get().equals(requestTenant.get()));
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof RoleGrant that)) {
			return false;
		}
		return role.equals(that.role) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(role, tenant);
	}

	@Override
	public String toString() {
		return "RoleGrant[role=" + role + ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
