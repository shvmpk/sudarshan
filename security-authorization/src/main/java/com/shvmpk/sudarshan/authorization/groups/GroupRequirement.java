package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable group requirement checked against effective group membership.
 *
 * <p>
 * An optional tenant restricts the requirement to that tenant context.
 * </p>
 */
public final class GroupRequirement {

	private final String name;

	private final Optional<TenantContext> tenant;

	private GroupRequirement(String name, TenantContext tenant) {
		this.name = ImmutableData.requireText(name, "group", 512);
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Requires membership in the supplied group.
	 * @param group group name or path
	 * @return group requirement
	 */
	public static GroupRequirement group(String group) {
		return new GroupRequirement(group, null);
	}

	/**
	 * Requires membership in the supplied group identity.
	 * @param group group identity
	 * @return group requirement
	 */
	public static GroupRequirement of(Group group) {
		Objects.requireNonNull(group, "group must not be null");
		return new GroupRequirement(group.name(), null);
	}

	/**
	 * Returns a requirement restricted to the supplied tenant context.
	 * @param tenant tenant context
	 * @return tenant-scoped requirement
	 */
	public GroupRequirement atTenant(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new GroupRequirement(this.name, tenant);
	}

	public String name() {
		return name;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	/**
	 * Returns whether the supplied effective group satisfies this requirement, excluding
	 * tenant checks.
	 * @param group effective group
	 * @return true when the group name matches
	 */
	public boolean matches(Group group) {
		Objects.requireNonNull(group, "group must not be null");
		return name.equals(group.name());
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof GroupRequirement that)) {
			return false;
		}
		return name.equals(that.name) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, tenant);
	}

	@Override
	public String toString() {
		return "GroupRequirement[name=" + name + ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
