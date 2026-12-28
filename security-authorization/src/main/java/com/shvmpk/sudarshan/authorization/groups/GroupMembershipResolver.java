package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Internal resolver combining the default trusted group source with ordered additional
 * group membership sources.
 */
final class GroupMembershipResolver {

	private final List<GroupMembershipSource> sources;

	GroupMembershipResolver(Collection<? extends GroupMembershipSource> additionalSources) {
		Objects.requireNonNull(additionalSources, "additionalSources must not be null");
		List<GroupMembershipSource> configured = new ArrayList<>(additionalSources.size() + 1);
		configured.add(new DefaultGroupMembershipSource());
		for (GroupMembershipSource source : additionalSources) {
			configured.add(Objects.requireNonNull(source, "group membership source must not be null"));
		}
		this.sources = List.copyOf(configured);
	}

	Set<GroupMembership> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Set<GroupMembership> memberships = new LinkedHashSet<>();
		for (GroupMembershipSource source : this.sources) {
			Collection<GroupMembership> resolved;
			try {
				resolved = source.resolve(request);
				if (resolved == null) {
					throw new GroupSourceFailure();
				}
				for (GroupMembership membership : resolved) {
					if (membership == null) {
						throw new GroupSourceFailure();
					}
					memberships.add(membership);
				}
			}
			catch (GroupSourceFailure failure) {
				throw failure;
			}
			catch (RuntimeException failure) {
				throw new GroupSourceFailure();
			}
		}
		return memberships;
	}

}
