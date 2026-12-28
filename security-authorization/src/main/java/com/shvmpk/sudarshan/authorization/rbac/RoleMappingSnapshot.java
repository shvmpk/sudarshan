package com.shvmpk.sudarshan.authorization.rbac;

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

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable snapshot of role hierarchy links and role-to-permission mappings.
 *
 * <p>
 * Every mutation in the registry replaces the whole snapshot and increments its revision.
 * Derived role and permission lookups are cached per snapshot, so a mapping change can
 * never reuse stale derived results: the new snapshot has an empty cache and a higher
 * revision, while callers evaluating an old snapshot still observe an internally
 * consistent old mapping.
 * </p>
 */
public final class RoleMappingSnapshot {

	private static final int MAX_CACHE_ENTRIES = 1024;

	private final long revision;

	private final Set<RoleHierarchyLink> hierarchy;

	private final Set<RolePermissionMapping> permissionMappings;

	private final ConcurrentMap<RoleExpansionKey, Set<Role>> expandedRolesCache = new ConcurrentHashMap<>();

	private final ConcurrentMap<PermissionLookupKey, Set<Permission>> permissionsCache = new ConcurrentHashMap<>();

	/**
	 * Creates an immutable snapshot.
	 * @param revision monotonically increasing revision
	 * @param hierarchy hierarchy links
	 * @param permissionMappings role-to-permission mappings
	 */
	public RoleMappingSnapshot(long revision, Collection<RoleHierarchyLink> hierarchy,
			Collection<RolePermissionMapping> permissionMappings) {
		if (revision < 0) {
			throw new IllegalArgumentException("revision must not be negative");
		}
		this.revision = revision;
		this.hierarchy = freeze(hierarchy, "hierarchy");
		this.permissionMappings = freeze(permissionMappings, "permissionMappings");
	}

	public static RoleMappingSnapshot empty(long revision) {
		return new RoleMappingSnapshot(revision, Set.of(), Set.of());
	}

	public long revision() {
		return revision;
	}

	public Set<RoleHierarchyLink> hierarchy() {
		return hierarchy;
	}

	public Set<RolePermissionMapping> permissionMappings() {
		return permissionMappings;
	}

	/**
	 * Resolves the active direct grants and hierarchy implication closure for the request
	 * tenant.
	 * @param grants trusted role grants
	 * @param requestTenant optional request tenant
	 * @return immutable effective roles
	 */
	public Set<Role> effectiveRoles(Collection<RoleGrant> grants, Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(grants, "grants must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Set<Role> directRoles = new LinkedHashSet<>();
		for (RoleGrant grant : grants) {
			Objects.requireNonNull(grant, "grant must not be null");
			if (grant.isActiveFor(requestTenant)) {
				directRoles.add(grant.role());
			}
		}
		if (directRoles.isEmpty()) {
			return Set.of();
		}
		RoleExpansionKey key = new RoleExpansionKey(Collections.unmodifiableSet(new LinkedHashSet<>(directRoles)),
				requestTenant);
		if (this.expandedRolesCache.size() >= MAX_CACHE_ENTRIES) {
			this.expandedRolesCache.clear();
		}
		return this.expandedRolesCache.computeIfAbsent(key, (ignored) -> expandRoles(directRoles, requestTenant));
	}

	/**
	 * Resolves permissions granted by the effective roles for the request tenant without
	 * an application scope.
	 * @param effectiveRoles effective roles
	 * @param requestTenant optional request tenant
	 * @return immutable effective permissions
	 */
	public Set<Permission> permissionsFor(Collection<Role> effectiveRoles, Optional<TenantContext> requestTenant) {
		return permissionsFor(effectiveRoles, requestTenant, Optional.empty());
	}

	/**
	 * Resolves permissions granted by the effective roles for the request tenant and
	 * optional application scope.
	 * @param effectiveRoles effective roles
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return immutable effective permissions
	 */
	public Set<Permission> permissionsFor(Collection<Role> effectiveRoles, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Objects.requireNonNull(effectiveRoles, "effectiveRoles must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Objects.requireNonNull(requestApplicationId, "requestApplicationId must not be null");
		Set<Role> roleCopy = new LinkedHashSet<>();
		for (Role role : effectiveRoles) {
			roleCopy.add(Objects.requireNonNull(role, "effective role must not be null"));
		}
		if (roleCopy.isEmpty() || this.permissionMappings.isEmpty()) {
			return Set.of();
		}
		Set<Role> frozenRoles = Collections.unmodifiableSet(new LinkedHashSet<>(roleCopy));
		PermissionLookupKey key = new PermissionLookupKey(frozenRoles, requestTenant, requestApplicationId);
		if (this.permissionsCache.size() >= MAX_CACHE_ENTRIES) {
			this.permissionsCache.clear();
		}
		return this.permissionsCache.computeIfAbsent(key,
				(ignored) -> resolvePermissions(frozenRoles, requestTenant, requestApplicationId));
	}

	/**
	 * Verifies that every required role is satisfied by at least one effective role under
	 * the request tenant.
	 * @param effectiveRoles effective roles
	 * @param requirements required roles (all must be satisfied)
	 * @param requestTenant optional request tenant
	 * @return true when every requirement matches
	 */
	public boolean satisfiesRoles(Collection<Role> effectiveRoles, Collection<RoleRequirement> requirements,
			Optional<TenantContext> requestTenant) {
		Objects.requireNonNull(effectiveRoles, "effectiveRoles must not be null");
		Objects.requireNonNull(requirements, "requirements must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		for (RoleRequirement requirement : requirements) {
			Objects.requireNonNull(requirement, "requirement must not be null");
			if (!tenantActive(requirement.tenant(), requestTenant)) {
				return false;
			}
			boolean matched = false;
			for (Role role : effectiveRoles) {
				if (requirement.matches(role)) {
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

	private Set<Role> expandRoles(Set<Role> directRoles, Optional<TenantContext> requestTenant) {
		Set<Role> expanded = new LinkedHashSet<>(directRoles);
		Deque<Role> pending = new ArrayDeque<>(directRoles);
		while (!pending.isEmpty()) {
			Role current = pending.removeFirst();
			for (RoleHierarchyLink link : this.hierarchy) {
				if (link.role().equals(current) && tenantActive(link.tenant(), requestTenant)
						&& expanded.add(link.impliedRole())) {
					pending.addLast(link.impliedRole());
				}
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(expanded));
	}

	private Set<Permission> resolvePermissions(Set<Role> effectiveRoles, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Set<Permission> permissions = new LinkedHashSet<>();
		for (RolePermissionMapping mapping : this.permissionMappings) {
			if (effectiveRoles.contains(mapping.role()) && tenantActive(mapping.tenant(), requestTenant)
					&& applicationActive(mapping.applicationId(), requestApplicationId)) {
				permissions.add(mapping.permission());
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(permissions));
	}

	static boolean tenantActive(Optional<TenantContext> scopedTenant, Optional<TenantContext> requestTenant) {
		return scopedTenant.isEmpty() || (requestTenant.isPresent() && scopedTenant.get().equals(requestTenant.get()));
	}

	static boolean applicationActive(Optional<String> scopedApplicationId, Optional<String> requestApplicationId) {
		return scopedApplicationId.isEmpty()
				|| (requestApplicationId.isPresent() && scopedApplicationId.get().equals(requestApplicationId.get()));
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
		if (!(other instanceof RoleMappingSnapshot that)) {
			return false;
		}
		return revision == that.revision && hierarchy.equals(that.hierarchy)
				&& permissionMappings.equals(that.permissionMappings);
	}

	@Override
	public int hashCode() {
		return Objects.hash(revision, hierarchy, permissionMappings);
	}

	@Override
	public String toString() {
		return "RoleMappingSnapshot[revision=" + revision + ", hierarchy=" + hierarchy.size() + ", permissionMappings="
				+ permissionMappings.size() + "]";
	}

	private record RoleExpansionKey(Set<Role> directRoles, Optional<TenantContext> tenant) {
	}

	private record PermissionLookupKey(Set<Role> effectiveRoles, Optional<TenantContext> tenant,
			Optional<String> applicationId) {
	}

}
