package com.shvmpk.sudarshan.authorization.groups;

import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;

/**
 * Trusted permission-grant source translating group-to-permission mappings into
 * permission grants for RBAC evaluation.
 *
 * <p>
 * Memberships are resolved per request and mappings are read from the current immutable
 * snapshot, so membership, mapping, and hierarchy changes are reflected immediately. A
 * failing or invalid membership source propagates to RBAC fail-closed handling.
 * </p>
 */
public final class GroupPermissionGrantSource implements PermissionGrantSource {

	private final GroupMappingRegistry registry;

	private final GroupMembershipResolver membershipResolver;

	/**
	 * Creates a source using the default trusted group source.
	 * @param registry group mapping registry
	 */
	public GroupPermissionGrantSource(GroupMappingRegistry registry) {
		this(registry, List.of());
	}

	/**
	 * Creates a source combining the default trusted group source with additional
	 * configured trusted sources.
	 * @param registry group mapping registry
	 * @param additionalSources additional trusted group membership sources
	 */
	public GroupPermissionGrantSource(GroupMappingRegistry registry,
			Collection<? extends GroupMembershipSource> additionalSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		this.membershipResolver = new GroupMembershipResolver(additionalSources);
	}

	@Override
	public Collection<Permission> resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		GroupMappingSnapshot snapshot = this.registry.snapshot();
		var requestTenant = request.tenant();
		var effectiveGroups = snapshot.effectiveGroups(this.membershipResolver.resolve(request), requestTenant);
		return List.copyOf(snapshot.permissionsFor(effectiveGroups, requestTenant, request.applicationId()));
	}

}
