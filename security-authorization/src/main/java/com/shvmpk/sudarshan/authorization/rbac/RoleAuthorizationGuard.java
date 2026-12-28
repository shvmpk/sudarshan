package com.shvmpk.sudarshan.authorization.rbac;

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
 * Programmatic and method-level role authorization guard delegating to the central
 * {@link AuthorizationCoordinator}.
 *
 * <p>
 * This guard provides explicit role checks for service or method code without enabling
 * Spring method security or defining framework annotations; annotation and
 * method-security interception are added by a later task. A denied or failed decision is
 * fail-closed.
 * </p>
 */
public final class RoleAuthorizationGuard {

	private final AuthorizationCoordinator coordinator;

	/**
	 * Creates a guard delegating to the supplied coordinator.
	 * @param coordinator central authorization coordinator
	 */
	public RoleAuthorizationGuard(AuthorizationCoordinator coordinator) {
		this.coordinator = Objects.requireNonNull(coordinator, "coordinator must not be null");
	}

	/**
	 * Evaluates required roles for an authorization request.
	 * @param request authorization request
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthorizationRequest request, Collection<RoleRequirement> requiredRoles) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest enriched = RbacAuthorizationAttributes.withRequiredRoles(request,
				validateRequiredRoles(requiredRoles));
		return evaluate(enriched);
	}

	/**
	 * Evaluates required roles for a principal, resource, and action using flat roles
	 * from the principal context as configured role grants.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			Collection<RoleRequirement> requiredRoles) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action);
		RbacAuthorizationAttributes.requiredRoles(builder, validateRequiredRoles(requiredRoles));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required roles for a principal, resource, and action using explicit
	 * trusted role grants.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param roleGrants trusted role grants
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			Collection<RoleGrant> roleGrants, Collection<RoleRequirement> requiredRoles) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action);
		RbacAuthorizationAttributes.roleGrants(builder, roleGrants);
		RbacAuthorizationAttributes.requiredRoles(builder, validateRequiredRoles(requiredRoles));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required roles for a tenant-scoped principal, resource, and action with
	 * explicit trusted role grants.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param roleGrants trusted role grants
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			TenantContext tenant, Collection<RoleGrant> roleGrants, Collection<RoleRequirement> requiredRoles) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(tenant, "tenant must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action).tenant(tenant);
		RbacAuthorizationAttributes.roleGrants(builder, roleGrants);
		RbacAuthorizationAttributes.requiredRoles(builder, validateRequiredRoles(requiredRoles));
		return evaluate(builder.build());
	}

	/**
	 * Checks required roles for an authorization request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param request authorization request
	 * @param requiredRoles required roles (all must be satisfied)
	 */
	public void check(AuthorizationRequest request, Collection<RoleRequirement> requiredRoles) {
		requireAllowed(authorize(request, requiredRoles));
	}

	/**
	 * Checks required roles for a principal, resource, and action, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredRoles required roles (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action,
			Collection<RoleRequirement> requiredRoles) {
		requireAllowed(authorize(principal, resource, action, requiredRoles));
	}

	/**
	 * Checks required roles for a principal, resource, and action with explicit trusted
	 * role grants, throwing {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param roleGrants trusted role grants
	 * @param requiredRoles required roles (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action,
			Collection<RoleGrant> roleGrants, Collection<RoleRequirement> requiredRoles) {
		requireAllowed(authorize(principal, resource, action, roleGrants, requiredRoles));
	}

	/**
	 * Checks tenant-scoped required roles with explicit trusted role grants, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param roleGrants trusted role grants
	 * @param requiredRoles required roles (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action, TenantContext tenant,
			Collection<RoleGrant> roleGrants, Collection<RoleRequirement> requiredRoles) {
		requireAllowed(authorize(principal, resource, action, tenant, roleGrants, requiredRoles));
	}

	private AuthorizationDecision evaluate(AuthorizationRequest request) {
		try {
			AuthorizationDecision decision = this.coordinator.authorize(request);
			if (decision == null) {
				return AuthorizationDecision.deny(RbacReasonCodes.ROLE_GUARD_FAILED);
			}
			return decision;
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(RbacReasonCodes.ROLE_GUARD_FAILED);
		}
	}

	private static List<RoleRequirement> validateRequiredRoles(Collection<RoleRequirement> requiredRoles) {
		Objects.requireNonNull(requiredRoles, "requiredRoles must not be null");
		if (requiredRoles.isEmpty()) {
			throw new IllegalArgumentException("requiredRoles must not be empty");
		}
		List<RoleRequirement> copy = new ArrayList<>(requiredRoles.size());
		for (RoleRequirement role : requiredRoles) {
			copy.add(Objects.requireNonNull(role, "required role must not be null"));
		}
		return List.copyOf(copy);
	}

	private static void requireAllowed(AuthorizationDecision decision) {
		if (decision == null || !decision.isAllowed()) {
			throw new AccessDeniedException("Access denied");
		}
	}

}
