package com.shvmpk.sudarshan.authorization.groups;

import java.util.Collection;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Extension point supplying trusted group memberships for an authorization request.
 *
 * <p>
 * Implementations must derive memberships only from validated identity data or trusted
 * configured sources and must not perform untrusted client-controlled lookups. Returning
 * {@code null} or throwing fails closed through group evaluation.
 * </p>
 */
@FunctionalInterface
public interface GroupMembershipSource {

	/**
	 * Resolves trusted group memberships for the request.
	 * @param request immutable authorization request
	 * @return group memberships; empty when none apply
	 */
	Collection<GroupMembership> resolve(AuthorizationRequest request);

}
