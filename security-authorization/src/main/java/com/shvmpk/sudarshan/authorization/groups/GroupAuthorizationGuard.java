package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.springframework.security.access.AccessDeniedException;

/**
 * Programmatic and method-level group authorization guard delegating to the central
 * {@link AuthorizationCoordinator}.
 *
 * <p>
 * This guard provides explicit group checks for service or method code without enabling
 * Spring method security or defining framework annotations; annotation and
 * method-security interception are added by a later task. A denied or failed decision is
 * fail-closed.
 * </p>
 */
public final class GroupAuthorizationGuard {

	private final AuthorizationCoordinator coordinator;

	/**
	 * Creates a guard delegating to the supplied coordinator.
	 * @param coordinator central authorization coordinator
	 */
	public GroupAuthorizationGuard(AuthorizationCoordinator coordinator) {
		this.coordinator = Objects.requireNonNull(coordinator, "coordinator must not be null");
	}

	/**
	 * Evaluates required group membership for an authorization request.
	 * @param request authorization request
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthorizationRequest request, Collection<GroupRequirement> requiredGroups) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest enriched = GroupAuthorizationAttributes.withRequiredGroups(request,
				validateRequiredGroups(requiredGroups));
		return evaluate(enriched);
	}

	/**
	 * Evaluates required group membership for a principal, resource, and action using
	 * groups from the principal context as trusted memberships.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			Collection<GroupRequirement> requiredGroups) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action);
		GroupAuthorizationAttributes.requiredGroups(builder, validateRequiredGroups(requiredGroups));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required group membership for a principal, resource, and action using
	 * explicit trusted memberships.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param memberships trusted group memberships
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			Collection<GroupMembership> memberships, Collection<GroupRequirement> requiredGroups) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action);
		GroupAuthorizationAttributes.memberships(builder, memberships);
		GroupAuthorizationAttributes.requiredGroups(builder, validateRequiredGroups(requiredGroups));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required group membership for a tenant-scoped principal, resource, and
	 * action with explicit trusted memberships.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param memberships trusted group memberships
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			TenantContext tenant, Collection<GroupMembership> memberships,
			Collection<GroupRequirement> requiredGroups) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(tenant, "tenant must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action).tenant(tenant);
		GroupAuthorizationAttributes.memberships(builder, memberships);
		GroupAuthorizationAttributes.requiredGroups(builder, validateRequiredGroups(requiredGroups));
		return evaluate(builder.build());
	}

	/**
	 * Checks required group membership for an authorization request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param request authorization request
	 * @param requiredGroups required groups (all must be satisfied)
	 */
	public void check(AuthorizationRequest request, Collection<GroupRequirement> requiredGroups) {
		requireAllowed(authorize(request, requiredGroups));
	}

	/**
	 * Checks required group membership for a principal, resource, and action, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredGroups required groups (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action,
			Collection<GroupRequirement> requiredGroups) {
		requireAllowed(authorize(principal, resource, action, requiredGroups));
	}

	/**
	 * Checks required group membership for a principal, resource, and action with
	 * explicit trusted memberships, throwing {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param memberships trusted group memberships
	 * @param requiredGroups required groups (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action,
			Collection<GroupMembership> memberships, Collection<GroupRequirement> requiredGroups) {
		requireAllowed(authorize(principal, resource, action, memberships, requiredGroups));
	}

	/**
	 * Checks tenant-scoped required group membership with explicit trusted memberships,
	 * throwing {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param memberships trusted group memberships
	 * @param requiredGroups required groups (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action, TenantContext tenant,
			Collection<GroupMembership> memberships, Collection<GroupRequirement> requiredGroups) {
		requireAllowed(authorize(principal, resource, action, tenant, memberships, requiredGroups));
	}

	private AuthorizationDecision evaluate(AuthorizationRequest request) {
		try {
			AuthorizationDecision decision = this.coordinator.authorize(request);
			if (decision == null) {
				return AuthorizationDecision.deny(GroupReasonCodes.GROUP_GUARD_FAILED);
			}
			return decision;
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(GroupReasonCodes.GROUP_GUARD_FAILED);
		}
	}

	private static List<GroupRequirement> validateRequiredGroups(Collection<GroupRequirement> requiredGroups) {
		Objects.requireNonNull(requiredGroups, "requiredGroups must not be null");
		if (requiredGroups.isEmpty()) {
			throw new IllegalArgumentException("requiredGroups must not be empty");
		}
		List<GroupRequirement> copy = new ArrayList<>(requiredGroups.size());
		for (GroupRequirement group : requiredGroups) {
			copy.add(Objects.requireNonNull(group, "required group must not be null"));
		}
		return List.copyOf(copy);
	}

	private static void requireAllowed(AuthorizationDecision decision) {
		if (decision == null || !decision.isAllowed()) {
			throw new AccessDeniedException("Access denied");
		}
	}

}
