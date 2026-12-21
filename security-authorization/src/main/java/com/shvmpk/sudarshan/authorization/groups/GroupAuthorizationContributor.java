package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Group {@link AuthorizationContributor} evaluating required group membership
 * and group-to-role/group-to-permission mappings through a versioned snapshot.
 *
 * <p>Missing required group membership denies explicitly. Group-derived role
 * and permission grants allow only when all requirements they can satisfy are
 * met; otherwise this contributor abstains so other strategies (such as RBAC)
 * can satisfy the requirement without conflicting explicit denies. Missing,
 * invalid, or failing membership sources deny rather than abstain into an
 * allow.</p>
 */
public final class GroupAuthorizationContributor implements AuthorizationContributor {

	private final GroupMappingRegistry registry;

	private final GroupMembershipResolver membershipResolver;

	/**
	 * Creates a contributor using the default trusted group source.
	 * @param registry group mapping registry
	 */
	public GroupAuthorizationContributor(GroupMappingRegistry registry) {
		this(registry, List.of());
	}

	/**
	 * Creates a contributor combining the default trusted group source with
	 * additional configured trusted sources.
	 * @param registry group mapping registry
	 * @param additionalSources additional trusted group membership sources
	 */
	public GroupAuthorizationContributor(GroupMappingRegistry registry,
			Collection<? extends GroupMembershipSource> additionalSources) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		this.membershipResolver = new GroupMembershipResolver(additionalSources);
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			List<GroupRequirement> requiredGroups = GroupAuthorizationAttributes.requiredGroups(request);
			List<RoleRequirement> requiredRoles = RbacAuthorizationAttributes.requiredRoles(request);
			Set<Permission> requiredPermissions = request.requiredPermissions();
			if (requiredGroups.isEmpty() && requiredRoles.isEmpty() && requiredPermissions.isEmpty()) {
				return AuthorizationDecision.abstain(GroupReasonCodes.GROUP_REQUIREMENT_NOT_APPLICABLE);
			}

			GroupMappingSnapshot snapshot = this.registry.snapshot();
			var requestTenant = request.tenant();
			var effectiveGroups = snapshot.effectiveGroups(this.membershipResolver.resolve(request),
					requestTenant);

			if (!requiredGroups.isEmpty()
					&& !snapshot.satisfiesGroups(effectiveGroups, requiredGroups, requestTenant)) {
				return AuthorizationDecision.deny(GroupReasonCodes.GROUP_REQUIRED_MISSING);
			}

			List<String> allowReasons = new ArrayList<>(3);
			if (!requiredGroups.isEmpty()) {
				allowReasons.add(GroupReasonCodes.GROUP_REQUIREMENT_SATISFIED);
			}
			if (!requiredRoles.isEmpty()) {
				if (!satisfiesRoles(snapshot.rolesFor(effectiveGroups, requestTenant), requiredRoles,
						requestTenant)) {
					return AuthorizationDecision.abstain(GroupReasonCodes.GROUP_ROLE_NOT_GRANTED);
				}
				allowReasons.add(GroupReasonCodes.GROUP_ROLE_SATISFIED);
			}
			if (!requiredPermissions.isEmpty()) {
				if (!snapshot.permissionsFor(effectiveGroups, requestTenant, request.applicationId())
					.containsAll(requiredPermissions)) {
					return AuthorizationDecision.abstain(GroupReasonCodes.GROUP_PERMISSION_NOT_GRANTED);
				}
				allowReasons.add(GroupReasonCodes.GROUP_PERMISSION_SATISFIED);
			}
			return AuthorizationDecision.allow(allowReasons);
		}
		catch (GroupSourceFailure failure) {
			return AuthorizationDecision.deny(GroupReasonCodes.GROUP_SOURCE_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(GroupReasonCodes.GROUP_EVALUATION_FAILED);
		}
	}

	private static boolean satisfiesRoles(Collection<Role> roles, Collection<RoleRequirement> requirements,
			Optional<TenantContext> requestTenant) {
		for (RoleRequirement requirement : requirements) {
			Objects.requireNonNull(requirement, "required role must not be null");
			if (!tenantActive(requirement.tenant(), requestTenant)) {
				return false;
			}
			boolean matched = false;
			for (Role role : roles) {
				if (requirement.matches(role)) {
					matched = true;
					break;
				}
			}
			if (!matched) {
				return false;
			}
		}
		return true;
	}

	private static boolean tenantActive(Optional<TenantContext> scopedTenant,
			Optional<TenantContext> requestTenant) {
		return scopedTenant.isEmpty()
				|| (requestTenant.isPresent() && scopedTenant.get().equals(requestTenant.get()));
	}
}
