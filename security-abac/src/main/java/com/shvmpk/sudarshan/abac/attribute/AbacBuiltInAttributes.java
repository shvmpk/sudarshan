package com.shvmpk.sudarshan.abac.attribute;

import java.util.List;

/**
 * Generic framework context attributes registered by default.
 *
 * <p>These definitions only expose generic identity, tenant, group, resource,
 * request, ownership, and clock facts. Department, designation, organization,
 * and custom mappings are registered by applications under their own names and
 * source keys.</p>
 */
public final class AbacBuiltInAttributes {

	/** Authenticated subject identifier. */
	public static final String USER_SUBJECT = "user.subject";

	/** Authenticated token issuer. */
	public static final String USER_ISSUER = "user.issuer";

	/** Authenticated client identifier. */
	public static final String USER_CLIENT_ID = "user.clientId";

	/** Authenticated roles. */
	public static final String USER_ROLES = "user.roles";

	/** Authenticated group memberships. */
	public static final String USER_GROUPS = "user.groups";

	/** Validated principal department attribute (source key {@code department}). */
	public static final String USER_DEPARTMENT = "user.department";

	/** Validated principal designation attribute (source key {@code designation}). */
	public static final String USER_DESIGNATION = "user.designation";

	/** Validated principal organization attribute (source key {@code organization}). */
	public static final String USER_ORGANIZATION = "user.organization";

	/** Resolved tenant identifier. */
	public static final String TENANT_ID = "tenant.id";

	/** Trusted group memberships. */
	public static final String GROUP_MEMBERSHIPS = "group.memberships";

	/** Requested resource type. */
	public static final String RESOURCE_TYPE = "resource.type";

	/** Requested resource identifier. */
	public static final String RESOURCE_ID = "resource.id";

	/** Whether the authenticated principal owns the requested resource. */
	public static final String OWNERSHIP_OWNED = "ownership.owned";

	/** Requested action name. */
	public static final String REQUEST_ACTION = "request.action";

	/** Request application identifier. */
	public static final String REQUEST_APPLICATION_ID = "request.applicationId";

	/** Request correlation identifier. */
	public static final String REQUEST_CORRELATION_ID = "request.correlationId";

	/** Current evaluation time. */
	public static final String TIME_NOW = "time.now";

	private static final List<AbacAttributeDefinition> DEFINITIONS = List.of(
			AbacAttributeDefinition.mapping(USER_SUBJECT, AbacAttributeCategory.USER, AbacValueType.STRING,
					"subject"),
			AbacAttributeDefinition.mapping(USER_ISSUER, AbacAttributeCategory.USER, AbacValueType.STRING,
					"issuer"),
			AbacAttributeDefinition.mapping(USER_CLIENT_ID, AbacAttributeCategory.USER, AbacValueType.STRING,
					"clientId"),
			AbacAttributeDefinition.mapping(USER_ROLES, AbacAttributeCategory.USER, AbacValueType.STRING_SET,
					"roles"),
			AbacAttributeDefinition.mapping(USER_GROUPS, AbacAttributeCategory.USER, AbacValueType.STRING_SET,
					"groups"),
			AbacAttributeDefinition.mapping(USER_DEPARTMENT, AbacAttributeCategory.DEPARTMENT,
					AbacValueType.STRING, "department"),
			AbacAttributeDefinition.mapping(USER_DESIGNATION, AbacAttributeCategory.DESIGNATION,
					AbacValueType.STRING, "designation"),
			AbacAttributeDefinition.mapping(USER_ORGANIZATION, AbacAttributeCategory.ORGANIZATION,
					AbacValueType.STRING, "organization"),
			AbacAttributeDefinition.mapping(TENANT_ID, AbacAttributeCategory.TENANT, AbacValueType.STRING,
					"id"),
			AbacAttributeDefinition.mapping(GROUP_MEMBERSHIPS, AbacAttributeCategory.GROUP,
					AbacValueType.STRING_SET, "memberships"),
			AbacAttributeDefinition.mapping(RESOURCE_TYPE, AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
					"type"),
			AbacAttributeDefinition.mapping(RESOURCE_ID, AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
					"id"),
			AbacAttributeDefinition.mapping(OWNERSHIP_OWNED, AbacAttributeCategory.OWNERSHIP,
					AbacValueType.BOOLEAN, "owned"),
			AbacAttributeDefinition.mapping(REQUEST_ACTION, AbacAttributeCategory.REQUEST,
					AbacValueType.STRING, "action"),
			AbacAttributeDefinition.mapping(REQUEST_APPLICATION_ID, AbacAttributeCategory.REQUEST,
					AbacValueType.STRING, "applicationId"),
			AbacAttributeDefinition.mapping(REQUEST_CORRELATION_ID, AbacAttributeCategory.REQUEST,
					AbacValueType.STRING, "correlationId"),
			AbacAttributeDefinition.mapping(TIME_NOW, AbacAttributeCategory.TIME, AbacValueType.INSTANT,
					"now"));

	private AbacBuiltInAttributes() {
	}

	/**
	 * Returns the default generic attribute definitions.
	 * @return immutable default definitions
	 */
	public static List<AbacAttributeDefinition> definitions() {
		return DEFINITIONS;
	}

}
