package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Extension point supplying trusted permission grants for an authorization request
 * independently of role-to-permission mappings.
 *
 * <p>
 * Implementations must derive permissions only from validated identity data, configured
 * mappings, or other trusted sources and must not perform untrusted client-controlled
 * lookups. Returning {@code null} or throwing fails closed through the RBAC contributor.
 * </p>
 */
@FunctionalInterface
public interface PermissionGrantSource {

	/**
	 * Resolves trusted permission grants for the request.
	 * @param request immutable authorization request
	 * @return granted permissions; empty when none apply
	 */
	Collection<Permission> resolve(AuthorizationRequest request);

}
