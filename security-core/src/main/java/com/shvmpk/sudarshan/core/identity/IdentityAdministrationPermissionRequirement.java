package com.shvmpk.sudarshan.core.identity;

import java.util.Collection;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable explicit authorization requirement for an administrative identity operation.
 *
 * <p>
 * An application supplies every identifier here: the resource, the action, and at least
 * one required permission. The framework never embeds permission or business resource
 * catalogs.
 * </p>
 *
 * @param resource application-defined resource being administered
 * @param action application-defined action
 * @param requiredPermissions explicit permissions that must all be granted
 */
public record IdentityAdministrationPermissionRequirement(Resource resource, Action action,
		Collection<Permission> requiredPermissions) {

	public IdentityAdministrationPermissionRequirement {
		resource = Objects.requireNonNull(resource, "resource must not be null");
		action = Objects.requireNonNull(action, "action must not be null");
		Set<Permission> copy = ImmutableData.freezeSet(requiredPermissions, "requiredPermissions");
		if (copy.isEmpty()) {
			throw new IllegalArgumentException("requiredPermissions must not be empty");
		}
		requiredPermissions = copy;
	}

	/**
	 * Creates a requirement.
	 * @param resource application-defined resource being administered
	 * @param action application-defined action
	 * @param requiredPermissions explicit permissions that must all be granted
	 * @return immutable requirement
	 */
	public static IdentityAdministrationPermissionRequirement of(Resource resource, Action action,
			Permission... requiredPermissions) {
		Objects.requireNonNull(requiredPermissions, "requiredPermissions must not be null");
		return new IdentityAdministrationPermissionRequirement(resource, action, Set.of(requiredPermissions));
	}

}
