package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable role-to-permission mapping with optional tenant scope.
 *
 * <p>Applications define all role and permission identifiers; the framework
 * hardcodes none. A tenant-scoped mapping applies only when the request
 * tenant matches.</p>
 */
public final class RolePermissionMapping {

	private final Role role;

	private final Permission permission;

	private final Optional<TenantContext> tenant;

	private RolePermissionMapping(Role role, Permission permission, TenantContext tenant) {
		this.role = Objects.requireNonNull(role, "role must not be null");
		this.permission = Objects.requireNonNull(permission, "permission must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a global role-to-permission mapping.
	 * @param role role
	 * @param permission permission
	 * @return mapping
	 */
	public static RolePermissionMapping of(Role role, Permission permission) {
		return new RolePermissionMapping(role, permission, null);
	}

	/**
	 * Creates a tenant-scoped role-to-permission mapping.
	 * @param role role
	 * @param permission permission
	 * @param tenant tenant scope
	 * @return mapping
	 */
	public static RolePermissionMapping of(Role role, Permission permission, TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new RolePermissionMapping(role, permission, tenant);
	}

	public Role role() {
		return role;
	}

	public Permission permission() {
		return permission;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof RolePermissionMapping that)) {
			return false;
		}
		return role.equals(that.role) && permission.equals(that.permission) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(role, permission, tenant);
	}

	@Override
	public String toString() {
		return "RolePermissionMapping[role=" + role + ", permission=" + permission + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}
}
