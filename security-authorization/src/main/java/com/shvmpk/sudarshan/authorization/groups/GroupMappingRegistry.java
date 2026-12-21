package com.shvmpk.sudarshan.authorization.groups;

import java.util.Collection;
import java.util.List;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Mutable registry of application-defined group hierarchy links,
 * group-to-role mappings, and group-to-permission mappings backed by immutable
 * versioned snapshots.
 *
 * <p>Implementations must apply updates atomically, increment
 * {@link #revision()} on every change, and never expose partially updated
 * mappings. Framework and application group/role/permission identifiers are
 * supplied by callers; none are predefined.</p>
 */
public interface GroupMappingRegistry {

	/**
	 * Returns the current mapping revision.
	 * @return monotonically increasing revision
	 */
	long revision();

	/**
	 * Returns an immutable snapshot of the current mappings.
	 * @return current snapshot
	 */
	GroupMappingSnapshot snapshot();

	/**
	 * Adds a group hierarchy implication. Duplicate links are idempotent.
	 * @param link hierarchy link
	 */
	void addHierarchy(GroupHierarchyLink link);

	/**
	 * Adds a hierarchy implication where holding {@code group} also grants
	 * {@code impliedGroup}. Duplicate links are idempotent.
	 * @param group implying group
	 * @param impliedGroup implied group
	 */
	default void addHierarchy(Group group, Group impliedGroup) {
		addHierarchy(GroupHierarchyLink.of(group, impliedGroup));
	}

	/**
	 * Removes a group hierarchy implication.
	 * @param link hierarchy link
	 * @return true when a link was removed
	 */
	boolean removeHierarchy(GroupHierarchyLink link);

	/**
	 * Adds a group-to-role mapping. Duplicate mappings are idempotent.
	 * @param mapping group-to-role mapping
	 */
	void mapRole(GroupRoleMapping mapping);

	/**
	 * Maps a group to a role. Duplicate mappings are idempotent.
	 * @param group group
	 * @param role role
	 */
	default void mapRole(Group group, Role role) {
		mapRole(GroupRoleMapping.of(group, role));
	}

	/**
	 * Removes a group-to-role mapping.
	 * @param mapping group-to-role mapping
	 * @return true when a mapping was removed
	 */
	boolean unmapRole(GroupRoleMapping mapping);

	/**
	 * Adds a group-to-permission mapping. Duplicate mappings are idempotent.
	 * @param mapping group-to-permission mapping
	 */
	void mapPermission(GroupPermissionMapping mapping);

	/**
	 * Maps a group to a permission. Duplicate mappings are idempotent.
	 * @param group group
	 * @param permission permission
	 */
	default void mapPermission(Group group, Permission permission) {
		mapPermission(GroupPermissionMapping.of(group, permission));
	}

	/**
	 * Removes a group-to-permission mapping.
	 * @param mapping group-to-permission mapping
	 * @return true when a mapping was removed
	 */
	boolean unmapPermission(GroupPermissionMapping mapping);

	/**
	 * Atomically replaces all hierarchy links, role mappings, and permission
	 * mappings.
	 * @param hierarchy hierarchy links
	 * @param roleMappings group-to-role mappings
	 * @param permissionMappings group-to-permission mappings
	 */
	void replaceMappings(Collection<GroupHierarchyLink> hierarchy, Collection<GroupRoleMapping> roleMappings,
			Collection<GroupPermissionMapping> permissionMappings);

	/**
	 * Removes all hierarchy links and mappings.
	 */
	default void clear() {
		replaceMappings(List.of(), List.of(), List.of());
	}
}
