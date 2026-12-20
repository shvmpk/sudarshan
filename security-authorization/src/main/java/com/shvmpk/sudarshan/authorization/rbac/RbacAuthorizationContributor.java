package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * RBAC {@link AuthorizationContributor} evaluating required roles and
 * role-to-permission mappings through a versioned mapping snapshot.
 *
 * <p>Applicable but unmet role or permission requirements deny explicitly.
 * Requests with no role or permission requirements abstain. Missing, invalid,
 * or failing role sources deny rather than abstain into an allow.</p>
 */
public final class RbacAuthorizationContributor implements AuthorizationContributor {

	private final RoleMappingRegistry registry;

	private final List<RoleGrantSource> sources;

	/**
	 * Creates a contributor using the default trusted role source.
	 * @param registry role mapping registry
	 */
	public RbacAuthorizationContributor(RoleMappingRegistry registry) {
		this(registry, List.of());
	}

	/**
	 * Creates a contributor combining the default trusted role source with
	 * additional configured trusted sources.
	 * @param registry role mapping registry
	 * @param additionalSources additional trusted role sources
	 */
	public RbacAuthorizationContributor(RoleMappingRegistry registry,
			Collection<? extends RoleGrantSource> additionalSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		Objects.requireNonNull(additionalSources, "additionalSources must not be null");
		List<RoleGrantSource> configuredSources = new ArrayList<>(additionalSources.size() + 1);
		configuredSources.add(new DefaultRoleGrantSource());
		for (RoleGrantSource source : additionalSources) {
			configuredSources.add(Objects.requireNonNull(source, "role grant source must not be null"));
		}
		this.sources = List.copyOf(configuredSources);
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			List<RoleRequirement> requiredRoles = RbacAuthorizationAttributes.requiredRoles(request);
			Set<Permission> requiredPermissions = request.requiredPermissions();
			if (requiredRoles.isEmpty() && requiredPermissions.isEmpty()) {
				return AuthorizationDecision.abstain(RbacReasonCodes.ROLE_REQUIREMENT_NOT_APPLICABLE);
			}

			RoleMappingSnapshot snapshot = this.registry.snapshot();
			Set<RoleGrant> grants = resolveGrants(request);
			var requestTenant = request.tenant();
			Set<Role> effectiveRoles = snapshot.effectiveRoles(grants, requestTenant);

			List<String> allowReasons = new ArrayList<>(2);
			if (!requiredRoles.isEmpty()) {
				if (!snapshot.satisfiesRoles(effectiveRoles, requiredRoles, requestTenant)) {
					return AuthorizationDecision.deny(RbacReasonCodes.ROLE_REQUIRED_MISSING);
				}
				allowReasons.add(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED);
			}
			if (!requiredPermissions.isEmpty()) {
				Set<Permission> effectivePermissions = snapshot.permissionsFor(effectiveRoles, requestTenant);
				if (!effectivePermissions.containsAll(requiredPermissions)) {
					return AuthorizationDecision.deny(RbacReasonCodes.ROLE_PERMISSION_MISSING);
				}
				allowReasons.add(RbacReasonCodes.ROLE_PERMISSION_SATISFIED);
			}
			return AuthorizationDecision.allow(allowReasons);
		}
		catch (RoleSourceFailure failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.ROLE_SOURCE_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.ROLE_EVALUATION_FAILED);
		}
	}

	private Set<RoleGrant> resolveGrants(AuthorizationRequest request) {
		Set<RoleGrant> grants = new LinkedHashSet<>();
		for (RoleGrantSource source : this.sources) {
			Collection<RoleGrant> resolved;
			try {
				resolved = source.resolve(request);
				if (resolved == null) {
					throw new RoleSourceFailure();
				}
				for (RoleGrant grant : resolved) {
					if (grant == null) {
						throw new RoleSourceFailure();
					}
					grants.add(grant);
				}
			}
			catch (RoleSourceFailure failure) {
				throw failure;
			}
			catch (RuntimeException failure) {
				throw new RoleSourceFailure();
			}
		}
		return grants;
	}

	private static final class RoleSourceFailure extends RuntimeException {

		private RoleSourceFailure() {
			super(null, null, false, false);
		}
	}
}
