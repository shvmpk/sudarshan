package com.shvmpk.sudarshan.core.audit;

import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Explicit authorization requirement for an audit administration operation.
 */
public record AuditAdministrationPermissionRequirement(Resource resource, Action action,
		Set<Permission> requiredPermissions) {

	public AuditAdministrationPermissionRequirement {
		resource = Objects.requireNonNull(resource, "resource must not be null");
		action = Objects.requireNonNull(action, "action must not be null");
		requiredPermissions = ImmutableData.freezeSet(requiredPermissions, "requiredPermissions");
		if (requiredPermissions.isEmpty()) {
			throw new IllegalArgumentException("requiredPermissions must not be empty");
		}
	}

	public static AuditAdministrationPermissionRequirement of(Resource resource, Action action, Permission permission) {
		return new AuditAdministrationPermissionRequirement(resource, action,
				Set.of(Objects.requireNonNull(permission, "permission must not be null")));
	}

}
