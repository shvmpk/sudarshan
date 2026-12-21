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
 * or failing role or permission sources deny rather than abstain into an
 * allow.</p>
 */
public final class RbacAuthorizationContributor implements AuthorizationContributor {

	private final RoleMappingRegistry registry;

	private final List<RoleGrantSource> sources;

	private final List<PermissionGrantSource> permissionSources;

	/**
	 * Creates a contributor using the default trusted role source and no
	 * additional permission sources.
	 * @param registry role mapping registry
	 */
	public RbacAuthorizationContributor(RoleMappingRegistry registry) {
		this(registry, List.of(), List.of());
	}

	/**
	 * Creates a contributor combining the default trusted role source with
	 * additional configured trusted sources and no additional permission
	 * sources.
	 * @param registry role mapping registry
	 * @param additionalSources additional trusted role sources
	 */
	public RbacAuthorizationContributor(RoleMappingRegistry registry,
			Collection<? extends RoleGrantSource> additionalSources) {
		this(registry, additionalSources, List.of());
	}

	/**
	 * Creates a contributor combining the default trusted role source with
	 * additional configured trusted role and permission sources.
	 * @param registry role mapping registry
	 * @param additionalSources additional trusted role sources
	 * @param permissionSources additional trusted permission sources
	 */
	public RbacAuthorizationContributor(RoleMappingRegistry registry,
			Collection<? extends RoleGrantSource> additionalSources,
			Collection<? extends PermissionGrantSource> permissionSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		Objects.requireNonNull(additionalSources, "additionalSources must not be null");
		Objects.requireNonNull(permissionSources, "permissionSources must not be null");
		List<RoleGrantSource> configuredSources = new ArrayList<>(additionalSources.size() + 1);
		configuredSources.add(new DefaultRoleGrantSource());
		for (RoleGrantSource source : additionalSources) {
			configuredSources.add(Objects.requireNonNull(source, "role grant source must not be null"));
		}
		this.sources = List.copyOf(configuredSources);
		List<PermissionGrantSource> configuredPermissionSources = new ArrayList<>(permissionSources.size());
		for (PermissionGrantSource source : permissionSources) {
			configuredPermissionSources
				.add(Objects.requireNonNull(source, "permission grant source must not be null"));
		}
		this.permissionSources = List.copyOf(configuredPermissionSources);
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
				Set<Permission> effectivePermissions = new LinkedHashSet<>(
						snapshot.permissionsFor(effectiveRoles, requestTenant));
				effectivePermissions.addAll(resolvePermissionSources(request));
				if (!effectivePermissions.containsAll(requiredPermissions)) {
					return AuthorizationDecision.deny(RbacReasonCodes.ROLE_PERMISSION_MISSING);
				}
				allowReasons.add(RbacReasonCodes.ROLE_PERMISSION_SATISFIED);
			}
			return AuthorizationDecision.allow(allowReasons);
		}
		catch (PermissionSourceFailure failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.PERMISSION_SOURCE_FAILED);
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

	private Set<Permission> resolvePermissionSources(AuthorizationRequest request) {
		Set<Permission> permissions = new LinkedHashSet<>();
		for (PermissionGrantSource source : this.permissionSources) {
			Collection<Permission> resolved;
			try {
				resolved = source.resolve(request);
				if (resolved == null) {
					throw new PermissionSourceFailure();
				}
				for (Permission permission : resolved) {
					if (permission == null) {
						throw new PermissionSourceFailure();
					}
					permissions.add(permission);
				}
			}
			catch (PermissionSourceFailure failure) {
				throw failure;
			}
			catch (RuntimeException failure) {
				throw new PermissionSourceFailure();
			}
		}
		return permissions;
	}

	private static final class RoleSourceFailure extends RuntimeException {

		private RoleSourceFailure() {
			super(null, null, false, false);
		}
	}

	private static final class PermissionSourceFailure extends RuntimeException {

		private PermissionSourceFailure() {
			super(null, null, false, false);
		}
	}
}
