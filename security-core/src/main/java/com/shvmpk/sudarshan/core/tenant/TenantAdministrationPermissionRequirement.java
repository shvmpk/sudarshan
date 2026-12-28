package com.shvmpk.sudarshan.core.tenant;

import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable explicit authorization requirement for a tenant administration operation.
 */
public record TenantAdministrationPermissionRequirement(Resource resource, Action action,
		Set<Permission> requiredPermissions) {

	public TenantAdministrationPermissionRequirement {
		resource = Objects.requireNonNull(resource, "resource must not be null");
		action = Objects.requireNonNull(action, "action must not be null");
		requiredPermissions = ImmutableData.freezeSet(requiredPermissions, "requiredPermissions");
		if (requiredPermissions.isEmpty()) {
			throw new IllegalArgumentException("requiredPermissions must not be empty");
		}
	}

	public static TenantAdministrationPermissionRequirement of(Resource resource, Action action,
			Permission permission) {
		return new TenantAdministrationPermissionRequirement(resource, action,
				Set.of(Objects.requireNonNull(permission, "permission must not be null")));
	}

}
