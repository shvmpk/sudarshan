package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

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

	private final RoleGrantResolver grantResolver;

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
		this.grantResolver = new RoleGrantResolver(additionalSources);
		Objects.requireNonNull(permissionSources, "permissionSources must not be null");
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
			List<RoleRequirement> requiredAnyRoles = RbacAuthorizationAttributes.requiredAnyRoles(request);
			Set<Permission> requiredPermissions = request.requiredPermissions();
			if (requiredRoles.isEmpty() && requiredAnyRoles.isEmpty() && requiredPermissions.isEmpty()) {
				return AuthorizationDecision.abstain(RbacReasonCodes.ROLE_REQUIREMENT_NOT_APPLICABLE);
			}

			RoleMappingSnapshot snapshot = this.registry.snapshot();
			Set<RoleGrant> grants = this.grantResolver.resolve(request);
			var requestTenant = request.tenant();
			Set<Role> effectiveRoles = snapshot.effectiveRoles(grants, requestTenant);

			List<String> allowReasons = new ArrayList<>(3);
			if (!requiredRoles.isEmpty()) {
				if (!snapshot.satisfiesRoles(effectiveRoles, requiredRoles, requestTenant)) {
					return AuthorizationDecision.deny(RbacReasonCodes.ROLE_REQUIRED_MISSING);
				}
				allowReasons.add(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED);
			}
			if (!requiredAnyRoles.isEmpty()) {
				if (!satisfiesAnyRole(snapshot, effectiveRoles, requiredAnyRoles, requestTenant)) {
					return AuthorizationDecision.deny(RbacReasonCodes.ROLE_ANY_REQUIRED_MISSING);
				}
				allowReasons.add(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED);
			}
			if (!requiredPermissions.isEmpty()) {
				Set<Permission> effectivePermissions = new LinkedHashSet<>(snapshot.permissionsFor(effectiveRoles,
						requestTenant, request.applicationId()));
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
		catch (RoleGrantSourceFailure failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.ROLE_SOURCE_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.ROLE_EVALUATION_FAILED);
		}
	}

	private static boolean satisfiesAnyRole(RoleMappingSnapshot snapshot, Set<Role> effectiveRoles,
			List<RoleRequirement> requirements, Optional<TenantContext> requestTenant) {
		for (RoleRequirement requirement : requirements) {
			if (snapshot.satisfiesRoles(effectiveRoles, List.of(requirement), requestTenant)) {
				return true;
			}
		}
		return false;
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

	private static final class PermissionSourceFailure extends RuntimeException {

		private PermissionSourceFailure() {
			super(null, null, false, false);
		}
	}
}
