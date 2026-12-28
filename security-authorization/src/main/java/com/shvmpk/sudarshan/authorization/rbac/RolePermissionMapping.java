package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable role-to-permission mapping with optional tenant and application scope.
 *
 * <p>
 * Applications define all role and permission identifiers; the framework hardcodes none.
 * A tenant- or application-scoped mapping applies only when the request matches that
 * scope.
 * </p>
 */
public final class RolePermissionMapping {

	private final Role role;

	private final Permission permission;

	private final Optional<TenantContext> tenant;

	private final Optional<String> applicationId;

	private RolePermissionMapping(Role role, Permission permission, TenantContext tenant, String applicationId) {
		this.role = Objects.requireNonNull(role, "role must not be null");
		this.permission = Objects.requireNonNull(permission, "permission must not be null");
		this.tenant = Optional.ofNullable(tenant);
		this.applicationId = Optional.ofNullable(applicationId)
			.map((value) -> ImmutableData.requireText(value, "applicationId", 255));
	}

	/**
	 * Creates a global role-to-permission mapping.
	 * @param role role
	 * @param permission permission
	 * @return mapping
	 */
	public static RolePermissionMapping of(Role role, Permission permission) {
		return new RolePermissionMapping(role, permission, null, null);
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
		return new RolePermissionMapping(role, permission, tenant, null);
	}

	/**
	 * Creates an application-scoped role-to-permission mapping.
	 * @param role role
	 * @param permission permission
	 * @param applicationId application scope
	 * @return mapping
	 */
	public static RolePermissionMapping ofApplication(Role role, Permission permission, String applicationId) {
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		return new RolePermissionMapping(role, permission, null, applicationId);
	}

	/**
	 * Creates a tenant- and application-scoped role-to-permission mapping.
	 * @param role role
	 * @param permission permission
	 * @param tenant tenant scope
	 * @param applicationId application scope
	 * @return mapping
	 */
	public static RolePermissionMapping of(Role role, Permission permission, TenantContext tenant,
			String applicationId) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		return new RolePermissionMapping(role, permission, tenant, applicationId);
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

	public Optional<String> applicationId() {
		return applicationId;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof RolePermissionMapping that)) {
			return false;
		}
		return role.equals(that.role) && permission.equals(that.permission) && tenant.equals(that.tenant)
				&& applicationId.equals(that.applicationId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(role, permission, tenant, applicationId);
	}

	@Override
	public String toString() {
		return "RolePermissionMapping[role=" + role + ", permission=" + permission + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + ", applicationId=" + applicationId.orElse("none")
				+ "]";
	}

}
