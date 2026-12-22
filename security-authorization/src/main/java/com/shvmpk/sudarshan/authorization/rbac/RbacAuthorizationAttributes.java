package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Helpers for storing RBAC requirements and trusted role grants on an
 * {@link AuthorizationRequest}.
 *
 * <p>Stored values are immutable framework models under namespaced attribute
 * keys. Callers must only supply trusted role grants resolved from validated
 * identity contexts or configured sources, never raw client input.</p>
 */
public final class RbacAuthorizationAttributes {

	/** Attribute key for trusted role grants. */
	public static final String ROLE_GRANTS = "com.shvmpk.sudarshan.authorization.rbac.roleGrants";

	/** Attribute key for required roles. */
	public static final String REQUIRED_ROLES = "com.shvmpk.sudarshan.authorization.rbac.requiredRoles";

	/** Attribute key for any-of required roles. */
	public static final String REQUIRED_ANY_ROLES = "com.shvmpk.sudarshan.authorization.rbac.requiredAnyRoles";

	private RbacAuthorizationAttributes() {
	}

	/**
	 * Sets trusted role grants on a request builder, replacing any previously
	 * set value.
	 * @param builder request builder
	 * @param grants role grants
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder roleGrants(AuthorizationRequest.Builder builder,
			Collection<RoleGrant> grants) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(ROLE_GRANTS, copyGrants(grants));
		return builder;
	}

	/**
	 * Sets required roles on a request builder, replacing any previously set
	 * value.
	 * @param builder request builder
	 * @param roles required roles
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder requiredRoles(AuthorizationRequest.Builder builder,
			Collection<RoleRequirement> roles) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(REQUIRED_ROLES, copyRequirements(roles));
		return builder;
	}

	/**
	 * Sets any-of required roles on a request builder, replacing any previously
	 * set value.
	 * @param builder request builder
	 * @param roles roles of which at least one must be satisfied
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder requiredAnyRoles(AuthorizationRequest.Builder builder,
			Collection<RoleRequirement> roles) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(REQUIRED_ANY_ROLES, copyRequirements(roles));
		return builder;
	}

	/**
	 * Returns a copy of the request with trusted role grants set.
	 * @param request source request
	 * @param grants role grants
	 * @return new request carrying the grants
	 */
	public static AuthorizationRequest withRoleGrants(AuthorizationRequest request, Collection<RoleGrant> grants) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		roleGrants(builder, grants);
		return builder.build();
	}

	/**
	 * Returns a copy of the request with required roles set.
	 * @param request source request
	 * @param roles required roles
	 * @return new request carrying the requirements
	 */
	public static AuthorizationRequest withRequiredRoles(AuthorizationRequest request,
			Collection<RoleRequirement> roles) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		requiredRoles(builder, roles);
		return builder.build();
	}

	/**
	 * Returns a copy of the request with any-of required roles set.
	 * @param request source request
	 * @param roles roles of which at least one must be satisfied
	 * @return new request carrying the requirements
	 */
	public static AuthorizationRequest withRequiredAnyRoles(AuthorizationRequest request,
			Collection<RoleRequirement> roles) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		requiredAnyRoles(builder, roles);
		return builder.build();
	}

	/**
	 * Reads trusted role grants from the request.
	 * @param request authorization request
	 * @return explicit role grants when present
	 */
	public static Optional<List<RoleGrant>> roleGrants(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(ROLE_GRANTS);
		if (value == null) {
			return Optional.empty();
		}
		if (!(value instanceof List<?> list)) {
			throw new IllegalArgumentException("role grants attribute is invalid");
		}
		List<RoleGrant> grants = new ArrayList<>(list.size());
		for (Object item : list) {
			if (!(item instanceof RoleGrant grant)) {
				throw new IllegalArgumentException("role grants attribute is invalid");
			}
			grants.add(grant);
		}
		return Optional.of(List.copyOf(grants));
	}

	/**
	 * Reads required roles from the request.
	 * @param request authorization request
	 * @return required roles; empty when none are set
	 */
	public static List<RoleRequirement> requiredRoles(AuthorizationRequest request) {
		return readRequirements(request, REQUIRED_ROLES, "required roles");
	}

	/**
	 * Reads any-of required roles from the request.
	 * @param request authorization request
	 * @return roles of which at least one must be satisfied; empty when none
	 * are set
	 */
	public static List<RoleRequirement> requiredAnyRoles(AuthorizationRequest request) {
		return readRequirements(request, REQUIRED_ANY_ROLES, "required any-roles");
	}

	private static List<RoleRequirement> readRequirements(AuthorizationRequest request, String key,
			String label) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(key);
		if (value == null) {
			return List.of();
		}
		if (!(value instanceof List<?> list)) {
			throw new IllegalArgumentException(label + " attribute is invalid");
		}
		List<RoleRequirement> roles = new ArrayList<>(list.size());
		for (Object item : list) {
			if (!(item instanceof RoleRequirement requirement)) {
				throw new IllegalArgumentException(label + " attribute is invalid");
			}
			roles.add(requirement);
		}
		return List.copyOf(roles);
	}

	private static List<RoleGrant> copyGrants(Collection<RoleGrant> grants) {
		Objects.requireNonNull(grants, "grants must not be null");
		List<RoleGrant> copy = new ArrayList<>(grants.size());
		for (RoleGrant grant : grants) {
			copy.add(Objects.requireNonNull(grant, "role grant must not be null"));
		}
		return List.copyOf(copy);
	}

	private static List<RoleRequirement> copyRequirements(Collection<RoleRequirement> roles) {
		Objects.requireNonNull(roles, "roles must not be null");
		List<RoleRequirement> copy = new ArrayList<>(roles.size());
		for (RoleRequirement role : roles) {
			copy.add(Objects.requireNonNull(role, "role requirement must not be null"));
		}
		return List.copyOf(copy);
	}

	private static AuthorizationRequest.Builder copyBuilder(AuthorizationRequest request) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(request.principal(), request.resource(),
				request.action());
		request.tenant().ifPresent(builder::tenant);
		request.applicationId().ifPresent(builder::applicationId);
		request.correlationId().ifPresent(builder::correlationId);
		builder.requiredPermissions(request.requiredPermissions());
		Map<String, Object> attributes = new LinkedHashMap<>(request.attributes());
		builder.attributes(attributes);
		return builder;
	}
}
