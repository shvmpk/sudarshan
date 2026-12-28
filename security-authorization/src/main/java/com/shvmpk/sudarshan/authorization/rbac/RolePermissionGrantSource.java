package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Trusted permission-grant source translating role-to-permission mappings into permission
 * grants.
 *
 * <p>
 * Role grants are resolved per request and mappings are read from the current immutable
 * snapshot, so role, hierarchy, mapping, tenant, and application scope changes are
 * reflected immediately. A failing or invalid role source propagates to fail-closed
 * handling.
 * </p>
 */
public final class RolePermissionGrantSource implements PermissionGrantSource {

	private final RoleMappingRegistry registry;

	private final RoleGrantResolver grantResolver;

	/**
	 * Creates a source using the default trusted role source.
	 * @param registry role mapping registry
	 */
	public RolePermissionGrantSource(RoleMappingRegistry registry) {
		this(registry, List.of());
	}

	/**
	 * Creates a source combining the default trusted role source with additional
	 * configured trusted sources.
	 * @param registry role mapping registry
	 * @param additionalSources additional trusted role sources
	 */
	public RolePermissionGrantSource(RoleMappingRegistry registry,
			Collection<? extends RoleGrantSource> additionalSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		this.grantResolver = new RoleGrantResolver(additionalSources);
	}

	@Override
	public Collection<Permission> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		RoleMappingSnapshot snapshot = this.registry.snapshot();
		Set<Role> effectiveRoles = snapshot.effectiveRoles(this.grantResolver.resolve(request), request.tenant());
		return List.copyOf(snapshot.permissionsFor(effectiveRoles, request.tenant(), request.applicationId()));
	}

}
