package com.shvmpk.sudarshan.authorization.permissions;

import java.util.Collection;

/**
 * Mutable registry of application-defined permission definitions backed by immutable
 * versioned snapshots.
 *
 * <p>
 * Implementations must apply updates atomically, increment {@link #revision()} on every
 * change, and never expose partially updated definitions. Applications supply all
 * resource, action, permission, tenant, and application identifiers; none are predefined
 * by the framework.
 * </p>
 */
public interface PermissionRegistry {

	/**
	 * Returns the current definition revision.
	 * @return monotonically increasing revision
	 */
	long revision();

	/**
	 * Returns an immutable snapshot of the current definitions.
	 * @return current snapshot
	 */
	PermissionSnapshot snapshot();

	/**
	 * Defines a permission. Defining a different mapping for the same permission and
	 * scope overrides the previous definition; identical definitions are idempotent.
	 * @param definition permission definition
	 */
	void define(PermissionDefinition definition);

	/**
	 * Removes an exactly matching permission definition.
	 * @param definition permission definition
	 * @return true when a definition was removed
	 */
	boolean remove(PermissionDefinition definition);

	/**
	 * Atomically replaces all permission definitions.
	 * @param definitions permission definitions with unique permission and scope
	 * combinations
	 */
	void replaceDefinitions(Collection<PermissionDefinition> definitions);

	/**
	 * Removes all permission definitions.
	 */
	default void clear() {
		replaceDefinitions(java.util.List.of());
	}

}
