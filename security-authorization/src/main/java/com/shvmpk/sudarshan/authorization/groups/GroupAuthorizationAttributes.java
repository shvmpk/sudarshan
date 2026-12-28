package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Helpers for storing group requirements and trusted group memberships on an
 * {@link AuthorizationRequest}.
 *
 * <p>
 * Stored values are immutable framework models under namespaced attribute keys. Callers
 * must only supply trusted memberships resolved from validated identity contexts or
 * configured sources, never raw client input.
 * </p>
 */
public final class GroupAuthorizationAttributes {

	/** Attribute key for trusted group memberships. */
	public static final String GROUP_MEMBERSHIPS = "com.shvmpk.sudarshan.authorization.groups.memberships";

	/** Attribute key for required groups. */
	public static final String REQUIRED_GROUPS = "com.shvmpk.sudarshan.authorization.groups.requiredGroups";

	private GroupAuthorizationAttributes() {
	}

	/**
	 * Sets trusted group memberships on a request builder, replacing any previously set
	 * value.
	 * @param builder request builder
	 * @param memberships group memberships
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder memberships(AuthorizationRequest.Builder builder,
			Collection<GroupMembership> memberships) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(GROUP_MEMBERSHIPS, copyMemberships(memberships));
		return builder;
	}

	/**
	 * Sets required groups on a request builder, replacing any previously set value.
	 * @param builder request builder
	 * @param requirements required groups
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder requiredGroups(AuthorizationRequest.Builder builder,
			Collection<GroupRequirement> requirements) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(REQUIRED_GROUPS, copyRequirements(requirements));
		return builder;
	}

	/**
	 * Returns a copy of the request with trusted group memberships set.
	 * @param request source request
	 * @param memberships group memberships
	 * @return new request carrying the memberships
	 */
	public static AuthorizationRequest withMemberships(AuthorizationRequest request,
			Collection<GroupMembership> memberships) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		memberships(builder, memberships);
		return builder.build();
	}

	/**
	 * Returns a copy of the request with required groups set.
	 * @param request source request
	 * @param requirements required groups
	 * @return new request carrying the requirements
	 */
	public static AuthorizationRequest withRequiredGroups(AuthorizationRequest request,
			Collection<GroupRequirement> requirements) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationRequest.Builder builder = copyBuilder(request);
		requiredGroups(builder, requirements);
		return builder.build();
	}

	/**
	 * Reads trusted group memberships from the request.
	 * @param request authorization request
	 * @return explicit memberships when present
	 */
	public static Optional<List<GroupMembership>> memberships(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(GROUP_MEMBERSHIPS);
		if (value == null) {
			return Optional.empty();
		}
		if (!(value instanceof List<?> list)) {
			throw new IllegalArgumentException("group memberships attribute is invalid");
		}
		List<GroupMembership> memberships = new ArrayList<>(list.size());
		for (Object item : list) {
			if (!(item instanceof GroupMembership membership)) {
				throw new IllegalArgumentException("group memberships attribute is invalid");
			}
			memberships.add(membership);
		}
		return Optional.of(List.copyOf(memberships));
	}

	/**
	 * Reads required groups from the request.
	 * @param request authorization request
	 * @return required groups; empty when none are set
	 */
	public static List<GroupRequirement> requiredGroups(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(REQUIRED_GROUPS);
		if (value == null) {
			return List.of();
		}
		if (!(value instanceof List<?> list)) {
			throw new IllegalArgumentException("required groups attribute is invalid");
		}
		List<GroupRequirement> requirements = new ArrayList<>(list.size());
		for (Object item : list) {
			if (!(item instanceof GroupRequirement requirement)) {
				throw new IllegalArgumentException("required groups attribute is invalid");
			}
			requirements.add(requirement);
		}
		return List.copyOf(requirements);
	}

	private static List<GroupMembership> copyMemberships(Collection<GroupMembership> memberships) {
		Objects.requireNonNull(memberships, "memberships must not be null");
		List<GroupMembership> copy = new ArrayList<>(memberships.size());
		for (GroupMembership membership : memberships) {
			copy.add(Objects.requireNonNull(membership, "group membership must not be null"));
		}
		return List.copyOf(copy);
	}

	private static List<GroupRequirement> copyRequirements(Collection<GroupRequirement> requirements) {
		Objects.requireNonNull(requirements, "requirements must not be null");
		List<GroupRequirement> copy = new ArrayList<>(requirements.size());
		for (GroupRequirement requirement : requirements) {
			copy.add(Objects.requireNonNull(requirement, "group requirement must not be null"));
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
