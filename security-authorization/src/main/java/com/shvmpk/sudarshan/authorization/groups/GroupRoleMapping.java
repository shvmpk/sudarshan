package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable group-to-role mapping with optional tenant scope.
 *
 * <p>
 * Applications define all group and role identifiers; the framework hardcodes none. A
 * tenant-scoped mapping applies only when the request tenant matches.
 * </p>
 */
public final class GroupRoleMapping {

	private final Group group;

	private final Role role;

	private final Optional<TenantContext> tenant;

	private GroupRoleMapping(Group group, Role role, TenantContext tenant) {
		this.group = Objects.requireNonNull(group, "group must not be null");
		this.role = Objects.requireNonNull(role, "role must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a global group-to-role mapping.
	 * @param group group identity
	 * @param role granted role
	 * @return mapping
	 */
	public static GroupRoleMapping of(Group group, Role role) {
		return new GroupRoleMapping(group, role, null);
	}

	/**
	 * Creates a tenant-scoped group-to-role mapping.
	 * @param group group identity
	 * @param role granted role
	 * @param tenant tenant scope
	 * @return mapping
	 */
	public static GroupRoleMapping of(Group group, Role role, TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new GroupRoleMapping(group, role, tenant);
	}

	public Group group() {
		return group;
	}

	public Role role() {
		return role;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof GroupRoleMapping that)) {
			return false;
		}
		return group.equals(that.group) && role.equals(that.role) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(group, role, tenant);
	}

	@Override
	public String toString() {
		return "GroupRoleMapping[group=" + group + ", role=" + role + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
