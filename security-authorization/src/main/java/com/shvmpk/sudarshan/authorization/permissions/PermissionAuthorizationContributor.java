package com.shvmpk.sudarshan.authorization.permissions;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Permission {@link AuthorizationContributor} evaluating application-defined
 * permissions through a versioned permission registry and trusted permission
 * grant sources.
 *
 * <p>Requests may carry explicit required permissions or rely on the registry
 * resolving permissions from the requested resource and action. Every required
 * permission must be defined for the request tenant/application scope and must
 * apply to the requested resource and action; unknown or inapplicable
 * permissions deny. Grants are resolved from trusted sources such as role
 * mappings, group mappings, or application-provided grant sources. Missing,
 * invalid, or failing sources deny rather than abstain into an allow.</p>
 */
public final class PermissionAuthorizationContributor implements AuthorizationContributor {

	private final PermissionRegistry registry;

	private final List<PermissionGrantSource> permissionSources;

	/**
	 * Creates a contributor without additional permission grant sources.
	 * @param registry permission registry
	 */
	public PermissionAuthorizationContributor(PermissionRegistry registry) {
		this(registry, List.of());
	}

	/**
	 * Creates a contributor combining the registry with trusted permission
	 * grant sources.
	 * @param registry permission registry
	 * @param permissionSources additional trusted permission sources
	 */
	public PermissionAuthorizationContributor(PermissionRegistry registry,
			Collection<? extends PermissionGrantSource> permissionSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		Objects.requireNonNull(permissionSources, "permissionSources must not be null");
		List<PermissionGrantSource> copy = new ArrayList<>(permissionSources.size());
		for (PermissionGrantSource source : permissionSources) {
			copy.add(Objects.requireNonNull(source, "permission source must not be null"));
		}
		this.permissionSources = List.copyOf(copy);
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			PermissionSnapshot snapshot = this.registry.snapshot();
			var requestTenant = request.tenant();
			var requestApplicationId = request.applicationId();
			Set<Permission> required = new LinkedHashSet<>(request.requiredPermissions());
			if (required.isEmpty()) {
				required.addAll(snapshot.resolve(request.resource(), request.action(), requestTenant,
						requestApplicationId));
			}
			if (required.isEmpty()) {
				return AuthorizationDecision.abstain(PermissionReasonCodes.PERMISSION_REQUIREMENT_NOT_APPLICABLE);
			}
			for (Permission permission : required) {
				if (!snapshot.isKnown(permission, requestTenant, requestApplicationId)) {
					return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_UNKNOWN);
				}
				if (!snapshot.isApplicable(permission, request.resource(), request.action(), requestTenant,
						requestApplicationId)) {
					return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE);
				}
			}
			Set<Permission> granted = resolvePermissionSources(request);
			if (!granted.containsAll(required)) {
				return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_REQUIRED_MISSING);
			}
			return AuthorizationDecision.allow(PermissionReasonCodes.PERMISSION_REQUIREMENT_SATISFIED);
		}
		catch (PermissionSourceFailure failure) {
			return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_SOURCE_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_EVALUATION_FAILED);
		}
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
