package com.shvmpk.sudarshan.authorization.permissions;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.springframework.security.access.AccessDeniedException;

/**
 * Programmatic and method-level permission authorization guard delegating to the central
 * {@link AuthorizationCoordinator}.
 *
 * <p>
 * This guard provides explicit permission checks for service or method code without
 * enabling Spring method security or defining framework annotations; annotation and
 * method-security interception are added by a later task. A denied or failed decision is
 * fail-closed.
 * </p>
 */
public final class PermissionAuthorizationGuard {

	private final AuthorizationCoordinator coordinator;

	/**
	 * Creates a guard delegating to the supplied coordinator.
	 * @param coordinator central authorization coordinator
	 */
	public PermissionAuthorizationGuard(AuthorizationCoordinator coordinator) {
		this.coordinator = Objects.requireNonNull(coordinator, "coordinator must not be null");
	}

	/**
	 * Evaluates required permissions for an authorization request.
	 * @param request authorization request
	 * @param requiredPermissions required permissions (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthorizationRequest request, Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(request, "request must not be null");
		return evaluate(withRequiredPermissions(request, validateRequiredPermissions(requiredPermissions)));
	}

	/**
	 * Evaluates required permissions for a principal, resource, and action.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredPermissions required permissions (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action);
		builder.requiredPermissions(validateRequiredPermissions(requiredPermissions));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required permissions for a tenant-scoped request.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param requiredPermissions required permissions (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			TenantContext tenant, Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(tenant, "tenant must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action).tenant(tenant);
		builder.requiredPermissions(validateRequiredPermissions(requiredPermissions));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required permissions for an application-scoped request.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param applicationId application identifier
	 * @param requiredPermissions required permissions (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			String applicationId, Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action)
			.applicationId(applicationId);
		builder.requiredPermissions(validateRequiredPermissions(requiredPermissions));
		return evaluate(builder.build());
	}

	/**
	 * Evaluates required permissions for a tenant- and application-scoped request.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param applicationId application identifier
	 * @param requiredPermissions required permissions (all must be satisfied)
	 * @return authorization decision
	 */
	public AuthorizationDecision authorize(AuthenticationContext principal, Resource resource, Action action,
			TenantContext tenant, String applicationId, Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(tenant, "tenant must not be null");
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action)
			.tenant(tenant)
			.applicationId(applicationId);
		builder.requiredPermissions(validateRequiredPermissions(requiredPermissions));
		return evaluate(builder.build());
	}

	/**
	 * Checks required permissions for an authorization request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param request authorization request
	 * @param requiredPermissions required permissions (all must be satisfied)
	 */
	public void check(AuthorizationRequest request, Collection<Permission> requiredPermissions) {
		requireAllowed(authorize(request, requiredPermissions));
	}

	/**
	 * Checks required permissions for a principal, resource, and action, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param requiredPermissions required permissions (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action,
			Collection<Permission> requiredPermissions) {
		requireAllowed(authorize(principal, resource, action, requiredPermissions));
	}

	/**
	 * Checks required permissions for a tenant-scoped request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param requiredPermissions required permissions (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action, TenantContext tenant,
			Collection<Permission> requiredPermissions) {
		requireAllowed(authorize(principal, resource, action, tenant, requiredPermissions));
	}

	/**
	 * Checks required permissions for an application-scoped request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param applicationId application identifier
	 * @param requiredPermissions required permissions (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action, String applicationId,
			Collection<Permission> requiredPermissions) {
		requireAllowed(authorize(principal, resource, action, applicationId, requiredPermissions));
	}

	/**
	 * Checks required permissions for a tenant- and application-scoped request, throwing
	 * {@link AccessDeniedException} when denied.
	 * @param principal authenticated principal
	 * @param resource target resource
	 * @param action requested action
	 * @param tenant resolved tenant context
	 * @param applicationId application identifier
	 * @param requiredPermissions required permissions (all must be satisfied)
	 */
	public void check(AuthenticationContext principal, Resource resource, Action action, TenantContext tenant,
			String applicationId, Collection<Permission> requiredPermissions) {
		requireAllowed(authorize(principal, resource, action, tenant, applicationId, requiredPermissions));
	}

	private AuthorizationDecision evaluate(AuthorizationRequest request) {
		try {
			AuthorizationDecision decision = this.coordinator.authorize(request);
			if (decision == null) {
				return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_GUARD_FAILED);
			}
			return decision;
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PermissionReasonCodes.PERMISSION_GUARD_FAILED);
		}
	}

	private static AuthorizationRequest withRequiredPermissions(AuthorizationRequest request,
			List<Permission> requiredPermissions) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(request.principal(), request.resource(),
				request.action());
		request.tenant().ifPresent(builder::tenant);
		request.applicationId().ifPresent(builder::applicationId);
		request.correlationId().ifPresent(builder::correlationId);
		builder.requiredPermissions(requiredPermissions);
		Map<String, Object> attributes = new LinkedHashMap<>(request.attributes());
		builder.attributes(attributes);
		return builder.build();
	}

	private static List<Permission> validateRequiredPermissions(Collection<Permission> requiredPermissions) {
		Objects.requireNonNull(requiredPermissions, "requiredPermissions must not be null");
		if (requiredPermissions.isEmpty()) {
			throw new IllegalArgumentException("requiredPermissions must not be empty");
		}
		List<Permission> copy = new ArrayList<>(requiredPermissions.size());
		for (Permission permission : requiredPermissions) {
			copy.add(Objects.requireNonNull(permission, "required permission must not be null"));
		}
		return List.copyOf(copy);
	}

	private static void requireAllowed(AuthorizationDecision decision) {
		if (decision == null || !decision.isAllowed()) {
			throw new AccessDeniedException("Access denied");
		}
	}

}
