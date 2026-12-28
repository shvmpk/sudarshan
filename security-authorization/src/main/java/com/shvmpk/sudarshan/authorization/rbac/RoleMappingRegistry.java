package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;
import java.util.List;

import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Mutable registry of application-defined role hierarchy links and role-to-permission
 * mappings backed by immutable versioned snapshots.
 *
 * <p>
 * Implementations must apply updates atomically, increment {@link #revision()} on every
 * change, and never expose partially updated mappings. Framework and application role
 * identifiers are supplied by callers; none are predefined.
 * </p>
 */
public interface RoleMappingRegistry {

	/**
	 * Returns the current mapping revision.
	 * @return monotonically increasing revision
	 */
	long revision();

	/**
	 * Returns an immutable snapshot of the current mappings.
	 * @return current snapshot
	 */
	RoleMappingSnapshot snapshot();

	/**
	 * Adds a role hierarchy implication. Duplicate links are idempotent.
	 * @param link hierarchy link
	 */
	void addHierarchy(RoleHierarchyLink link);

	/**
	 * Adds a hierarchy implication where holding {@code role} grants {@code impliedRole}.
	 * Duplicate links are idempotent.
	 * @param role implying role
	 * @param impliedRole implied role
	 */
	default void addHierarchy(Role role, Role impliedRole) {
		addHierarchy(RoleHierarchyLink.of(role, impliedRole));
	}

	/**
	 * Removes a hierarchy implication.
	 * @param link hierarchy link
	 * @return true when a link was removed
	 */
	boolean removeHierarchy(RoleHierarchyLink link);

	/**
	 * Adds a role-to-permission mapping. Duplicate mappings are idempotent.
	 * @param mapping role-to-permission mapping
	 */
	void mapPermission(RolePermissionMapping mapping);

	/**
	 * Maps a role to a permission. Duplicate mappings are idempotent.
	 * @param role role
	 * @param permission permission
	 */
	default void mapPermission(Role role, Permission permission) {
		mapPermission(RolePermissionMapping.of(role, permission));
	}

	/**
	 * Removes a role-to-permission mapping.
	 * @param mapping role-to-permission mapping
	 * @return true when a mapping was removed
	 */
	boolean unmapPermission(RolePermissionMapping mapping);

	/**
	 * Atomically replaces all hierarchy links and permission mappings.
	 * @param hierarchy hierarchy links
	 * @param permissionMappings role-to-permission mappings
	 */
	void replaceMappings(Collection<RoleHierarchyLink> hierarchy, Collection<RolePermissionMapping> permissionMappings);

	/**
	 * Removes all hierarchy links and permission mappings.
	 */
	default void clear() {
		replaceMappings(List.of(), List.of());
	}

}
