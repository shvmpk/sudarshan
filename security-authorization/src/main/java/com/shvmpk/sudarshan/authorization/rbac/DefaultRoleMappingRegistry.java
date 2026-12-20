package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Thread-safe in-memory {@link RoleMappingRegistry} that publishes immutable
 * snapshots atomically.
 */
public final class DefaultRoleMappingRegistry implements RoleMappingRegistry {

	private final Object mutationLock = new Object();

	private volatile RoleMappingSnapshot snapshot = RoleMappingSnapshot.empty(0);

	@Override
	public long revision() {
		return this.snapshot.revision();
	}

	@Override
	public RoleMappingSnapshot snapshot() {
		return this.snapshot;
	}

	@Override
	public void addHierarchy(RoleHierarchyLink link) {
		Objects.requireNonNull(link, "link must not be null");
		synchronized (this.mutationLock) {
			RoleMappingSnapshot current = this.snapshot;
			if (current.hierarchy().contains(link)) {
				return;
			}
			Set<RoleHierarchyLink> updated = new LinkedHashSet<>(current.hierarchy());
			updated.add(link);
			this.snapshot = new RoleMappingSnapshot(current.revision() + 1, updated,
					current.permissionMappings());
		}
	}

	@Override
	public boolean removeHierarchy(RoleHierarchyLink link) {
		Objects.requireNonNull(link, "link must not be null");
		synchronized (this.mutationLock) {
			RoleMappingSnapshot current = this.snapshot;
			if (!current.hierarchy().contains(link)) {
				return false;
			}
			Set<RoleHierarchyLink> updated = new LinkedHashSet<>(current.hierarchy());
			updated.remove(link);
			this.snapshot = new RoleMappingSnapshot(current.revision() + 1, updated,
					current.permissionMappings());
			return true;
		}
	}

	@Override
	public void mapPermission(RolePermissionMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			RoleMappingSnapshot current = this.snapshot;
			if (current.permissionMappings().contains(mapping)) {
				return;
			}
			Set<RolePermissionMapping> updated = new LinkedHashSet<>(current.permissionMappings());
			updated.add(mapping);
			this.snapshot = new RoleMappingSnapshot(current.revision() + 1, current.hierarchy(), updated);
		}
	}

	@Override
	public boolean unmapPermission(RolePermissionMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			RoleMappingSnapshot current = this.snapshot;
			if (!current.permissionMappings().contains(mapping)) {
				return false;
			}
			Set<RolePermissionMapping> updated = new LinkedHashSet<>(current.permissionMappings());
			updated.remove(mapping);
			this.snapshot = new RoleMappingSnapshot(current.revision() + 1, current.hierarchy(), updated);
			return true;
		}
	}

	@Override
	public void replaceMappings(Collection<RoleHierarchyLink> hierarchy,
			Collection<RolePermissionMapping> permissionMappings) {
		Objects.requireNonNull(hierarchy, "hierarchy must not be null");
		Objects.requireNonNull(permissionMappings, "permissionMappings must not be null");
		Set<RoleHierarchyLink> links = new LinkedHashSet<>();
		for (RoleHierarchyLink link : hierarchy) {
			links.add(Objects.requireNonNull(link, "hierarchy element must not be null"));
		}
		Set<RolePermissionMapping> mappings = new LinkedHashSet<>();
		for (RolePermissionMapping mapping : permissionMappings) {
			mappings.add(Objects.requireNonNull(mapping, "permission mapping element must not be null"));
		}
		synchronized (this.mutationLock) {
			RoleMappingSnapshot current = this.snapshot;
			this.snapshot = new RoleMappingSnapshot(current.revision() + 1, links, mappings);
		}
	}

	/**
	 * Creates a registry initialized with the supplied mappings.
	 * @param hierarchy hierarchy links
	 * @param permissionMappings role-to-permission mappings
	 * @return initialized registry
	 */
	public static DefaultRoleMappingRegistry withMappings(Collection<RoleHierarchyLink> hierarchy,
			Collection<RolePermissionMapping> permissionMappings) {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.replaceMappings(hierarchy, permissionMappings);
		return registry;
	}
}
