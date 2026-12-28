package com.shvmpk.sudarshan.authorization.groups;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable group hierarchy implication: holding {@link #group()} also grants membership
 * in {@link #impliedGroup()}.
 *
 * <p>
 * Hierarchy links model nested groups and group inheritance independently of group names;
 * slash-delimited paths additionally inherit their parent paths automatically. Evaluators
 * handle cycles safely. An optional tenant restricts the implication to that tenant
 * context.
 * </p>
 */
public final class GroupHierarchyLink {

	private final Group group;

	private final Group impliedGroup;

	private final Optional<TenantContext> tenant;

	private GroupHierarchyLink(Group group, Group impliedGroup, TenantContext tenant) {
		this.group = Objects.requireNonNull(group, "group must not be null");
		this.impliedGroup = Objects.requireNonNull(impliedGroup, "impliedGroup must not be null");
		this.tenant = Optional.ofNullable(tenant);
	}

	/**
	 * Creates a global hierarchy link.
	 * @param group group that implies the other group
	 * @param impliedGroup implied group
	 * @return hierarchy link
	 */
	public static GroupHierarchyLink of(Group group, Group impliedGroup) {
		return new GroupHierarchyLink(group, impliedGroup, null);
	}

	/**
	 * Creates a tenant-scoped hierarchy link.
	 * @param group group that implies the other group
	 * @param impliedGroup implied group
	 * @param tenant tenant scope
	 * @return hierarchy link
	 */
	public static GroupHierarchyLink of(Group group, Group impliedGroup, TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new GroupHierarchyLink(group, impliedGroup, tenant);
	}

	public Group group() {
		return group;
	}

	public Group impliedGroup() {
		return impliedGroup;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof GroupHierarchyLink that)) {
			return false;
		}
		return group.equals(that.group) && impliedGroup.equals(that.impliedGroup) && tenant.equals(that.tenant);
	}

	@Override
	public int hashCode() {
		return Objects.hash(group, impliedGroup, tenant);
	}

	@Override
	public String toString() {
		return "GroupHierarchyLink[group=" + group + ", impliedGroup=" + impliedGroup + ", tenant="
				+ tenant.map(TenantContext::tenantId).orElse("none") + "]";
	}

}
