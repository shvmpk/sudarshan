package com.shvmpk.sudarshan.authorization.groups;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Thread-safe in-memory {@link GroupMappingRegistry} that publishes immutable snapshots
 * atomically.
 */
public final class DefaultGroupMappingRegistry implements GroupMappingRegistry {

	private final Object mutationLock = new Object();

	private volatile GroupMappingSnapshot snapshot = GroupMappingSnapshot.empty(0);

	@Override
	public long revision() {
		return this.snapshot.revision();
	}

	@Override
	public GroupMappingSnapshot snapshot() {
		return this.snapshot;
	}

	@Override
	public void addHierarchy(GroupHierarchyLink link) {
		Objects.requireNonNull(link, "link must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (current.hierarchy().contains(link)) {
				return;
			}
			Set<GroupHierarchyLink> updated = new LinkedHashSet<>(current.hierarchy());
			updated.add(link);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, updated, current.roleMappings(),
					current.permissionMappings());
		}
	}

	@Override
	public boolean removeHierarchy(GroupHierarchyLink link) {
		Objects.requireNonNull(link, "link must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (!current.hierarchy().contains(link)) {
				return false;
			}
			Set<GroupHierarchyLink> updated = new LinkedHashSet<>(current.hierarchy());
			updated.remove(link);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, updated, current.roleMappings(),
					current.permissionMappings());
			return true;
		}
	}

	@Override
	public void mapRole(GroupRoleMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (current.roleMappings().contains(mapping)) {
				return;
			}
			Set<GroupRoleMapping> updated = new LinkedHashSet<>(current.roleMappings());
			updated.add(mapping);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, current.hierarchy(), updated,
					current.permissionMappings());
		}
	}

	@Override
	public boolean unmapRole(GroupRoleMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (!current.roleMappings().contains(mapping)) {
				return false;
			}
			Set<GroupRoleMapping> updated = new LinkedHashSet<>(current.roleMappings());
			updated.remove(mapping);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, current.hierarchy(), updated,
					current.permissionMappings());
			return true;
		}
	}

	@Override
	public void mapPermission(GroupPermissionMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (current.permissionMappings().contains(mapping)) {
				return;
			}
			Set<GroupPermissionMapping> updated = new LinkedHashSet<>(current.permissionMappings());
			updated.add(mapping);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, current.hierarchy(),
					current.roleMappings(), updated);
		}
	}

	@Override
	public boolean unmapPermission(GroupPermissionMapping mapping) {
		Objects.requireNonNull(mapping, "mapping must not be null");
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			if (!current.permissionMappings().contains(mapping)) {
				return false;
			}
			Set<GroupPermissionMapping> updated = new LinkedHashSet<>(current.permissionMappings());
			updated.remove(mapping);
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, current.hierarchy(),
					current.roleMappings(), updated);
			return true;
		}
	}

	@Override
	public void replaceMappings(Collection<GroupHierarchyLink> hierarchy, Collection<GroupRoleMapping> roleMappings,
			Collection<GroupPermissionMapping> permissionMappings) {
		Objects.requireNonNull(hierarchy, "hierarchy must not be null");
		Objects.requireNonNull(roleMappings, "roleMappings must not be null");
		Objects.requireNonNull(permissionMappings, "permissionMappings must not be null");
		Set<GroupHierarchyLink> links = new LinkedHashSet<>();
		for (GroupHierarchyLink link : hierarchy) {
			links.add(Objects.requireNonNull(link, "hierarchy element must not be null"));
		}
		Set<GroupRoleMapping> roles = new LinkedHashSet<>();
		for (GroupRoleMapping mapping : roleMappings) {
			roles.add(Objects.requireNonNull(mapping, "role mapping element must not be null"));
		}
		Set<GroupPermissionMapping> permissions = new LinkedHashSet<>();
		for (GroupPermissionMapping mapping : permissionMappings) {
			permissions.add(Objects.requireNonNull(mapping, "permission mapping element must not be null"));
		}
		synchronized (this.mutationLock) {
			GroupMappingSnapshot current = this.snapshot;
			this.snapshot = new GroupMappingSnapshot(current.revision() + 1, links, roles, permissions);
		}
	}

	/**
	 * Creates a registry initialized with the supplied mappings.
	 * @param hierarchy hierarchy links
	 * @param roleMappings group-to-role mappings
	 * @param permissionMappings group-to-permission mappings
	 * @return initialized registry
	 */
	public static DefaultGroupMappingRegistry withMappings(Collection<GroupHierarchyLink> hierarchy,
			Collection<GroupRoleMapping> roleMappings, Collection<GroupPermissionMapping> permissionMappings) {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		registry.replaceMappings(hierarchy, roleMappings, permissionMappings);
		return registry;
	}

}
