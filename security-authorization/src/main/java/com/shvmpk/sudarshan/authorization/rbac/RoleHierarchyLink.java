package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable role hierarchy implication: holding {@link #role()} also grants
 * {@link #impliedRole()}.
 *
 * <p>
 * Hierarchy links form a directed acyclic graph logically; evaluators handle cycles
 * safely. An optional tenant restricts the implication to that tenant context.
 * </p>
 */
public final class RoleHierarchyLink {

	private final Role role;

	private final Role impliedRole;

	private final Optional<TenantContext> tenant;

	private RoleHierarchyLink(Role role, Role impliedRole, TenantContext tenant) {
		this.role = Objects.requireNonNull(role, "role must not be null");
		this.impliedRole = Objects.requireNonNull(impliedRole, "impliedRole must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a global hierarchy link.
	 * @param role role that implies the other role
	 * @param impliedRole implied role
	 * @return hierarchy link
	 */
	public static RoleHierarchyLink of(Role role, Role impliedRole) {
		return new RoleHierarchyLink(role, impliedRole, null);
	}

	/**
	 * Creates a tenant-scoped hierarchy link.
	 * @param role role that implies the other role
	 * @param impliedRole implied role
	 * @param tenant tenant scope
	 * @return hierarchy link
	 */
	public static RoleHierarchyLink of(Role role, Role impliedRole, TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new RoleHierarchyLink(role, impliedRole, tenant);
	}

	public Role role() {
		return role;
	}

	public Role impliedRole() {
		return impliedRole;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof RoleHierarchyLink that)) {
			return false;
		}
		return role.equals(that.role) && impliedRole.equals(that.impliedRole) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(role, impliedRole, tenant);
	}

	@Override
	public String toString() {
		return "RoleHierarchyLink[role=" + role + ", impliedRole=" + impliedRole + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
