package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable snapshot of group hierarchy links, group-to-role mappings, and
 * group-to-permission mappings.
 *
 * <p>Every mutation in the registry replaces the whole snapshot and increments
 * its revision. Derived group, role, and permission lookups are cached per
 * snapshot, so a mapping or hierarchy change can never reuse stale derived
 * results: the new snapshot has an empty cache and a higher revision, while
 * callers evaluating an old snapshot still observe an internally consistent
 * old mapping. Membership inputs are part of each cache key and are resolved
 * per evaluation, so membership changes also never reuse stale results.</p>
 */
public final class GroupMappingSnapshot {

	private static final int MAX_CACHE_ENTRIES = 1024;

	private final long revision;

	private final Set<GroupHierarchyLink> hierarchy;

	private final Set<GroupRoleMapping> roleMappings;

	private final Set<GroupPermissionMapping> permissionMappings;

	private final ConcurrentMap<GroupExpansionKey, Set<Group>> expandedGroupsCache = new ConcurrentHashMap<>();

	private final ConcurrentMap<RoleLookupKey, Set<Role>> rolesCache = new ConcurrentHashMap<>();

	private final ConcurrentMap<PermissionLookupKey, Set<Permission>> permissionsCache = new ConcurrentHashMap<>();

	/**
	 * Creates an immutable snapshot.
	 * @param revision monotonically increasing revision
	 * @param hierarchy hierarchy links
	 * @param roleMappings group-to-role mappings
	 * @param permissionMappings group-to-permission mappings
	 */
	public GroupMappingSnapshot(long revision, Collection<GroupHierarchyLink> hierarchy,
			Collection<GroupRoleMapping> roleMappings, Collection<GroupPermissionMapping> permissionMappings) {
		if (revision < 0) {
			throw new IllegalArgumentException("revision must not be negative");
		}
		this.revision = revision;
		this.hierarchy = freeze(hierarchy, "hierarchy");
		this.roleMappings = freeze(roleMappings, "roleMappings");
		this.permissionMappings = freeze(permissionMappings, "permissionMappings");
	}

	public static GroupMappingSnapshot empty(long revision) {
		return new GroupMappingSnapshot(revision, Set.of(), Set.of(), Set.of());
	}

	public long revision() {
		return revision;
	}

	public Set<GroupHierarchyLink> hierarchy() {
		return hierarchy;
	}

	public Set<GroupRoleMapping> roleMappings() {
		return roleMappings;
	}

	public Set<GroupPermissionMapping> permissionMappings() {
		return permissionMappings;
	}

	/**
	 * Resolves active direct memberships and the transitive hierarchy
	 * implication closure for the request tenant. Slash-delimited group paths
	 * also imply their parent paths.
	 * @param memberships trusted group memberships
	 * @param requestTenant optional request tenant
	 * @return immutable effective groups
	 */
	public Set<Group> effectiveGroups(Collection<GroupMembership> memberships, Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(memberships, "memberships must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Set<Group> directGroups = new LinkedHashSet<>();
		for (GroupMembership membership : memberships) {
			Objects.requireNonNull(membership, "membership must not be null");
			if (membership.isActiveFor(requestTenant)) {
				directGroups.add(membership.group());
			}
		}
		if (directGroups.isEmpty()) {
			return Set.of();
		}
		Set<GroupMembership> frozenMemberships = freezeMemberships(memberships);
		GroupExpansionKey key = new GroupExpansionKey(frozenMemberships, requestTenant);
		if (this.expandedGroupsCache.size() >= MAX_CACHE_ENTRIES) {
			this.expandedGroupsCache.clear();
		}
		return this.expandedGroupsCache.computeIfAbsent(key, (ignored) -> expandGroups(directGroups, requestTenant));
	}

	/**
	 * Resolves roles granted by the effective groups for the request tenant.
	 * @param effectiveGroups effective groups
	 * @param requestTenant optional request tenant
	 * @return immutable effective roles
	 */
	public Set<Role> rolesFor(Collection<Group> effectiveGroups, Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(effectiveGroups, "effectiveGroups must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Set<Group> frozenGroups = freezeGroups(effectiveGroups);
		if (frozenGroups.isEmpty() || this.roleMappings.isEmpty()) {
			return Set.of();
		}
		RoleLookupKey key = new RoleLookupKey(frozenGroups, requestTenant);
		if (this.rolesCache.size() >= MAX_CACHE_ENTRIES) {
			this.rolesCache.clear();
		}
		return this.rolesCache.computeIfAbsent(key, (ignored) -> resolveRoles(frozenGroups, requestTenant));
	}

	/**
	 * Resolves permissions granted by the effective groups for the request
	 * tenant without an application scope.
	 * @param effectiveGroups effective groups
	 * @param requestTenant optional request tenant
	 * @return immutable effective permissions
	 */
	public Set<Permission> permissionsFor(Collection<Group> effectiveGroups, Optional<TenantContext> requestTenant) {
		return permissionsFor(effectiveGroups, requestTenant, Optional.empty());
	}

	/**
	 * Resolves permissions granted by the effective groups for the request
	 * tenant and optional application scope.
	 * @param effectiveGroups effective groups
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return immutable effective permissions
	 */
	public Set<Permission> permissionsFor(Collection<Group> effectiveGroups, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Objects.requireNonNull(effectiveGroups, "effectiveGroups must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Objects.requireNonNull(requestApplicationId, "requestApplicationId must not be null");
		Set<Group> frozenGroups = freezeGroups(effectiveGroups);
		if (frozenGroups.isEmpty() || this.permissionMappings.isEmpty()) {
			return Set.of();
		}
		PermissionLookupKey key = new PermissionLookupKey(frozenGroups, requestTenant, requestApplicationId);
		if (this.permissionsCache.size() >= MAX_CACHE_ENTRIES) {
			this.permissionsCache.clear();
		}
		return this.permissionsCache.computeIfAbsent(key,
				(ignored) -> resolvePermissions(frozenGroups, requestTenant, requestApplicationId));
	}

	/**
	 * Verifies that every required group is satisfied by an effective group
	 * under the request tenant.
	 * @param effectiveGroups effective groups
	 * @param requirements required groups (all must be satisfied)
	 * @param requestTenant optional request tenant
	 * @return true when every requirement matches
	 */
	public boolean satisfiesGroups(Collection<Group> effectiveGroups, Collection<GroupRequirement> requirements,
			Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(effectiveGroups, "effectiveGroups must not be null");
		Objects.requireNonNull(requirements, "requirements must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		for (GroupRequirement requirement : requirements) {
			Objects.requireNonNull(requirement, "requirement must not be null");
			if (!tenantActive(requirement.tenant(), requestTenant)) {
				return false;
			}
			boolean matched = false;
			for (Group group : effectiveGroups) {
				if (requirement.matches(group)) {
					matched = true;
					break;
				}
			}
			if (!matched) {
				return false;
			}
		}
		return true;
	}

	private Set<Group> expandGroups(Set<Group> directGroups, Optional<TenantContext> requestTenant) {
		Set<Group> expanded = new LinkedHashSet<>();
		Deque<Group> pending = new ArrayDeque<>();
		for (Group group : directGroups) {
			enqueueGroup(group, expanded, pending);
		}
		while (!pending.isEmpty()) {
			Group current = pending.removeFirst();
			for (GroupHierarchyLink link : this.hierarchy) {
				if (link.group().equals(current) && tenantActive(link.tenant(), requestTenant)) {
					enqueueGroup(link.impliedGroup(), expanded, pending);
				}
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(expanded));
	}

	private static void enqueueGroup(Group group, Set<Group> expanded, Deque<Group> pending) {
		if (expanded.add(group)) {
			pending.addLast(group);
		}
		String current = group.name();
		while (current.startsWith("/")) {
			int lastSlash = current.lastIndexOf('/');
			if (lastSlash <= 0) {
				break;
			}
			current = current.substring(0, lastSlash);
			Group ancestor = Group.of(current);
			if (!expanded.add(ancestor)) {
				break;
			}
			pending.addLast(ancestor);
		}
	}

	private Set<Role> resolveRoles(Set<Group> effectiveGroups, Optional<TenantContext> requestTenant) {
		Set<Role> roles = new LinkedHashSet<>();
		for (GroupRoleMapping mapping : this.roleMappings) {
			if (effectiveGroups.contains(mapping.group()) && tenantActive(mapping.tenant(), requestTenant)) {
				roles.add(mapping.role());
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(roles));
	}

	private Set<Permission> resolvePermissions(Set<Group> effectiveGroups, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Set<Permission> permissions = new LinkedHashSet<>();
		for (GroupPermissionMapping mapping : this.permissionMappings) {
			if (effectiveGroups.contains(mapping.group()) && tenantActive(mapping.tenant(), requestTenant)
					&& applicationActive(mapping.applicationId(), requestApplicationId)) {
				permissions.add(mapping.permission());
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(permissions));
	}

	static boolean tenantActive(Optional<TenantContext> scopedTenant, Optional<TenantContext> requestTenant) {
		return scopedTenant.isEmpty()
				|| (requestTenant.isPresent() && scopedTenant.get().equals(requestTenant.get()));
	}

	static boolean applicationActive(Optional<String> scopedApplicationId, Optional<String> requestApplicationId) {
		return scopedApplicationId.isEmpty()
				|| (requestApplicationId.isPresent() && scopedApplicationId.get().equals(requestApplicationId.get()));
	}

	private static Set<GroupMembership> freezeMemberships(Collection<GroupMembership> memberships) {
		Set<GroupMembership> copy = new LinkedHashSet<>();
		for (GroupMembership membership : memberships) {
			copy.add(Objects.requireNonNull(membership, "membership must not be null"));
		}
		return Collections.unmodifiableSet(copy);
	}

	private static Set<Group> freezeGroups(Collection<Group> groups) {
		Set<Group> copy = new LinkedHashSet<>();
		for (Group group : groups) {
			copy.add(Objects.requireNonNull(group, "group must not be null"));
		}
		return Collections.unmodifiableSet(copy);
	}

	private static <T> Set<T> freeze(Collection<T> values, String field) {
		Objects.requireNonNull(values, field + " must not be null");
		Set<T> copy = new LinkedHashSet<>();
		for (T value : values) {
			copy.add(Objects.requireNonNull(value, field + " element must not be null"));
		}
		return Collections.unmodifiableSet(copy);
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof GroupMappingSnapshot that)) {
			return false;
		}
		return revision == that.revision && hierarchy.equals(that.hierarchy) && roleMappings.equals(that.roleMappings)
				&& permissionMappings.equals(that.permissionMappings);
	}

	@Override
	public int hashCode() {
		return Objects.hash(revision, hierarchy, roleMappings, permissionMappings);
	}

	@Override
	public String toString() {
		return "GroupMappingSnapshot[revision=" + revision + ", hierarchy=" + hierarchy.size() + ", roleMappings="
				+ roleMappings.size() + ", permissionMappings=" + permissionMappings.size() + "]";
	}

	private record GroupExpansionKey(Set<GroupMembership> memberships, Optional<TenantContext> tenant) {
	}

	private record RoleLookupKey(Set<Group> effectiveGroups, Optional<TenantContext> tenant) {
	}

	private record PermissionLookupKey(Set<Group> effectiveGroups, Optional<TenantContext> tenant,
			Optional<String> applicationId) {
	}
}
