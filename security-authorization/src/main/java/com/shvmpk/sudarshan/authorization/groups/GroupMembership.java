package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable group membership from a trusted membership source with optional tenant scope.
 *
 * <p>
 * A tenant-scoped membership is only active when the authorization request carries the
 * same tenant. A membership without a tenant is globally active.
 * </p>
 */
public final class GroupMembership {

	private final Group group;

	private final Optional<TenantContext> tenant;

	private GroupMembership(Group group, TenantContext tenant) {
		this.group = Objects.requireNonNull(group, "group must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a globally active group membership.
	 * @param group group identity
	 * @return group membership
	 */
	public static GroupMembership of(Group group) {
		return new GroupMembership(group, null);
	}

	/**
	 * Creates a globally active group membership.
	 * @param group group name
	 * @return group membership
	 */
	public static GroupMembership of(String group) {
		return new GroupMembership(Group.of(group), null);
	}

	/**
	 * Returns a membership scoped to the supplied tenant.
	 * @param tenant tenant context
	 * @return tenant-scoped group membership
	 */
	public GroupMembership atTenant(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new GroupMembership(this.group, tenant);
	}

	public Group group() {
		return group;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	/**
	 * Returns whether this membership is active for the request tenant.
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
		if (!(other instanceof GroupMembership that)) {
			return false;
		}
		return group.equals(that.group) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(group, tenant);
	}

	@Override
	public String toString() {
		return "GroupMembership[group=" + group + ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none")
				+ "]";
	}

}
