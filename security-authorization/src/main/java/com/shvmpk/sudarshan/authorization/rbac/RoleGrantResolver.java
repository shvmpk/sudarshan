package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Internal resolver combining the default trusted role source with ordered
 * additional role grant sources.
 */
final class RoleGrantResolver {

	private final List<RoleGrantSource> sources;

	RoleGrantResolver(Collection<? extends RoleGrantSource> additionalSources) {
		Objects.requireNonNull(additionalSources, "additionalSources must not be null");
		List<RoleGrantSource> configured = new ArrayList<>(additionalSources.size() + 1);
		configured.add(new DefaultRoleGrantSource());
		for (RoleGrantSource source : additionalSources) {
			configured.add(Objects.requireNonNull(source, "role grant source must not be null"));
		}
		this.sources = List.copyOf(configured);
	}

	Set<RoleGrant> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Set<RoleGrant> grants = new LinkedHashSet<>();
		for (RoleGrantSource source : this.sources) {
			Collection<RoleGrant> resolved;
			try {
				resolved = source.resolve(request);
				if (resolved == null) {
					throw new RoleGrantSourceFailure();
				}
				for (RoleGrant grant : resolved) {
					if (grant == null) {
						throw new RoleGrantSourceFailure();
					}
					grants.add(grant);
				}
			}
			catch (RoleGrantSourceFailure failure) {
				throw failure;
			}
			catch (RuntimeException failure) {
				throw new RoleGrantSourceFailure();
			}
		}
		return grants;
	}

}
