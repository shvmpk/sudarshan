package com.shvmpk.sudarshan.core.policy;

import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable explicit authorization requirement for a policy administration operation.
 *
 * @param resource application-defined resource
 * @param action application-defined action
 * @param requiredPermissions non-empty set of required permissions
 */
public record PolicyAdministrationPermissionRequirement(Resource resource, Action action,
		Set<Permission> requiredPermissions) {

	public PolicyAdministrationPermissionRequirement {
		resource = Objects.requireNonNull(resource, "resource must not be null");
		action = Objects.requireNonNull(action, "action must not be null");
		requiredPermissions = ImmutableData.freezeSet(requiredPermissions, "requiredPermissions");
		if (requiredPermissions.isEmpty()) {
			throw new IllegalArgumentException("requiredPermissions must not be empty");
		}
	}

	/**
	 * Creates a requirement for a single explicit permission.
	 * @param resource resource
	 * @param action action
	 * @param permission required permission
	 * @return immutable requirement
	 */
	public static PolicyAdministrationPermissionRequirement of(Resource resource, Action action,
			Permission permission) {
		return new PolicyAdministrationPermissionRequirement(resource, action,
				Set.of(Objects.requireNonNull(permission, "permission must not be null")));
	}

}
