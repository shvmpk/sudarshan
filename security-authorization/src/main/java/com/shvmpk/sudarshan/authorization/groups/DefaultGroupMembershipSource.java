package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Default trusted group-membership source.
 *
 * <p>
 * When the request carries explicit trusted group memberships (for example from a
 * configured membership store), those memberships are used. Otherwise the groups on the
 * authenticated {@code AuthenticationContext} are used as trusted group memberships;
 * those groups originate from validated JWT claim converters or equivalent trusted
 * authentication enrichment.
 * </p>
 */
public final class DefaultGroupMembershipSource implements GroupMembershipSource {

	@Override
	public Collection<GroupMembership> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		var explicit = GroupAuthorizationAttributes.memberships(request);
		if (explicit.isPresent()) {
			return explicit.get();
		}
		List<GroupMembership> memberships = new ArrayList<>();
		for (String group : request.principal().groups()) {
			memberships.add(GroupMembership.of(group));
		}
		return List.copyOf(memberships);
	}

}
