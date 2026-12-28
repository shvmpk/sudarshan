package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Default trusted role-grant source.
 *
 * <p>
 * When the request carries explicit trusted role grants (for example realm/client roles
 * extracted from a validated JWT), those grants are used. Otherwise the flat roles on the
 * authenticated {@code AuthenticationContext} are treated as configured roles.
 * </p>
 */
public final class DefaultRoleGrantSource implements RoleGrantSource {

	@Override
	public Collection<RoleGrant> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		var explicit = RbacAuthorizationAttributes.roleGrants(request);
		if (explicit.isPresent()) {
			return explicit.get();
		}
		List<RoleGrant> grants = new ArrayList<>();
		for (String role : request.principal().roles()) {
			grants.add(RoleGrant.configured(role));
		}
		return List.copyOf(grants);
	}

}
