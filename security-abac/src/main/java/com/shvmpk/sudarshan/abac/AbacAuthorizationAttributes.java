package com.shvmpk.sudarshan.abac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Helpers for storing ABAC requirements on an {@link AuthorizationRequest}.
 *
 * <p>
 * Requirements are immutable framework models stored under a namespaced attribute key.
 * Attribute values themselves must come from trusted framework or application context,
 * never unvalidated client input.
 * </p>
 */
public final class AbacAuthorizationAttributes {

	/** Attribute key for ABAC requirements. */
	public static final String REQUIREMENTS = "com.shvmpk.sudarshan.abac.requirements";

	private AbacAuthorizationAttributes() {
	}

	/**
	 * Sets requirements on a request builder, replacing any previously set value.
	 * @param builder request builder
	 * @param requirements ABAC requirements
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder requirements(AuthorizationRequest.Builder builder,
			Collection<AbacRequirement> requirements) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(REQUIREMENTS, copyRequirements(requirements));
		return builder;
	}

	/**
	 * Sets one requirement built from conditions on a request builder.
	 * @param builder request builder
	 * @param conditions conditions all of which must hold
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder require(AuthorizationRequest.Builder builder,
			AbacCondition... conditions) {
		Objects.requireNonNull(builder, "builder must not be null");
		Objects.requireNonNull(conditions, "conditions must not be null");
		return requirements(builder, List.of(new AbacRequirement(List.of(conditions))));
	}

	/**
	 * Returns a copy of the request with its existing attributes preserved and ABAC
	 * requirements set.
	 * @param request source request
	 * @param requirements ABAC requirements
	 * @return new request carrying the requirements
	 */
	public static AuthorizationRequest withRequirements(AuthorizationRequest request,
			Collection<AbacRequirement> requirements) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		requirements(builder, requirements);
		return builder.build();
	}

	/**
	 * Reads ABAC requirements from the request.
	 * @param request authorization request
	 * @return requirements; empty when none are set
	 */
	public static List<AbacRequirement> requirements(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(REQUIREMENTS);
		if (value == null) {
			return List.of();
		}
		if (!(value instanceof List<?> list)) {
			throw new IllegalArgumentException("ABAC requirements attribute is invalid");
		}
		List<AbacRequirement> requirements = new ArrayList<>(list.size());
		for (Object item : list) {
			if (!(item instanceof AbacRequirement requirement)) {
				throw new IllegalArgumentException("ABAC requirements attribute is invalid");
			}
			requirements.add(requirement);
		}
		return List.copyOf(requirements);
	}

	private static List<AbacRequirement> copyRequirements(Collection<AbacRequirement> requirements) {
		Objects.requireNonNull(requirements, "requirements must not be null");
		List<AbacRequirement> copy = new ArrayList<>(requirements.size());
		for (AbacRequirement requirement : requirements) {
			copy.add(Objects.requireNonNull(requirement, "requirement must not be null"));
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
