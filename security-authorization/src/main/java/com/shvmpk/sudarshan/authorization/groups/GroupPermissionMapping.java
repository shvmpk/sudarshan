package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable group-to-permission mapping with optional tenant and application scope.
 *
 * <p>
 * Applications define all group and permission identifiers; the framework hardcodes none.
 * A tenant- or application-scoped mapping applies only when the request matches that
 * scope.
 * </p>
 */
public final class GroupPermissionMapping {

	private final Group group;

	private final Permission permission;

	private final Optional<TenantContext> tenant;

	private final Optional<String> applicationId;

	private GroupPermissionMapping(Group group, Permission permission, TenantContext tenant, String applicationId) {
		this.group = Objects.requireNonNull(group, "group must not be null");
		this.permission = Objects.requireNonNull(permission, "permission must not be null");
		this.tenant = Optional.ofNullable(tenant);
		this.applicationId = Optional.ofNullable(applicationId)
			.map((value) -> ImmutableData.requireText(value, "applicationId", 255));
	}

	/**
	 * Creates a global group-to-permission mapping.
	 * @param group group identity
	 * @param permission granted permission
	 * @return mapping
	 */
	public static GroupPermissionMapping of(Group group, Permission permission) {
		return new GroupPermissionMapping(group, permission, null, null);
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
		return new GroupPermissionMapping(group, permission, tenant, null);
	}

	/**
	 * Creates an application-scoped group-to-permission mapping.
	 * @param group group identity
	 * @param permission granted permission
	 * @param applicationId application scope
	 * @return mapping
	 */
	public static GroupPermissionMapping ofApplication(Group group, Permission permission, String applicationId) {
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		return new GroupPermissionMapping(group, permission, null, applicationId);
	}

	/**
	 * Creates a tenant- and application-scoped group-to-permission mapping.
	 * @param group group identity
	 * @param permission granted permission
	 * @param tenant tenant scope
	 * @param applicationId application scope
	 * @return mapping
	 */
	public static GroupPermissionMapping of(Group group, Permission permission, TenantContext tenant,
			String applicationId) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		return new GroupPermissionMapping(group, permission, tenant, applicationId);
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

	public Optional<String> applicationId() {
		return applicationId;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof GroupPermissionMapping that)) {
			return false;
		}
		return group.equals(that.group) && permission.equals(that.permission) && tenant.equals(that.tenant)
				&& applicationId.equals(that.applicationId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(group, permission, tenant, applicationId);
	}

	@Override
	public String toString() {
		return "GroupPermissionMapping[group=" + group + ", permission=" + permission + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + ", applicationId=" + applicationId.orElse("none")
				+ "]";
	}

}
