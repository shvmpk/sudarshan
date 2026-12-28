package com.shvmpk.sudarshan.policy;

/**
 * Generic trusted framework context attributes available to policy attribute conditions.
 *
 * <p>
 * Applications may also use their own principal or request attributes; framework-derived
 * values resolve after application attributes so supplied values cannot spoof identity,
 * tenant, resource, request, or clock facts.
 * </p>
 */
public final class PolicyAttributes {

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

	/** Trusted group memberships. */
	public static final String GROUP_MEMBERSHIPS = "group.memberships";

	/** Resolved tenant identifier. */
	public static final String TENANT_ID = "tenant.id";

	/** Requested resource type. */
	public static final String RESOURCE_TYPE = "resource.type";

	/** Requested resource identifier. */
	public static final String RESOURCE_ID = "resource.id";

	/** Requested action name. */
	public static final String REQUEST_ACTION = "request.action";

	/** Request application identifier. */
	public static final String REQUEST_APPLICATION_ID = "request.applicationId";

	/** Request correlation identifier. */
	public static final String REQUEST_CORRELATION_ID = "request.correlationId";

	/** Current evaluation time. */
	public static final String TIME_NOW = "time.now";

	private PolicyAttributes() {
	}

}
