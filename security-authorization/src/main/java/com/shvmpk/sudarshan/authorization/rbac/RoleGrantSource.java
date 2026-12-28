package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Extension point supplying trusted role grants for an authorization request.
 *
 * <p>
 * Implementations must derive grants only from validated identity data or trusted
 * configured sources and must not perform untrusted client-controlled lookups. Returning
 * {@code null} or throwing fails closed through the RBAC contributor.
 * </p>
 */
@FunctionalInterface
public interface RoleGrantSource {

	/**
	 * Resolves trusted role grants for the request.
	 * @param request immutable authorization request
	 * @return role grants; empty when none apply
	 */
	Collection<RoleGrant> resolve(AuthorizationRequest request);

}
