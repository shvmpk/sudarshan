package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable group-to-permission mapping with optional tenant scope.
 *
 * <p>Applications define all group and permission identifiers; the framework
 * hardcodes none. A tenant-scoped mapping applies only when the request
 * tenant matches.</p>
 */
public final class GroupPermissionMapping {

	private final Group group;

	private final Permission permission;

	private final Optional<TenantContext> tenant;

	private GroupPermissionMapping(Group group, Permission permission, TenantContext tenant) {
		this.group = Objects.requireNonNull(group, "group must not be null");
		this.permission = Objects.requireNonNull(permission, "permission must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a global group-to-permission mapping.
	 * @param group group identity
	 * @param permission granted permission
	 * @return mapping
	 */
	public static GroupPermissionMapping of(Group group, Permission permission) {
		return new GroupPermissionMapping(group, permission, null);
	}

	/**
	 * Creates a tenant-scoped group-to-permission mapping.
	 * @param group group identity
	 * @param permission granted permission
	 * @param tenant tenant scope
	 * @return mapping
	 */
	public static GroupPermissionMapping of(Group group, Permission permission, TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new GroupPermissionMapping(group, permission, tenant);
	}

	public Group group() {
		return group;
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
		if (!(other instanceof GroupPermissionMapping that)) {
			return false;
		}
		return group.equals(that.group) && permission.equals(that.permission) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(group, permission, tenant);
	}

	@Override
	public String toString() {
		return "GroupPermissionMapping[group=" + group + ", permission=" + permission + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}
}
