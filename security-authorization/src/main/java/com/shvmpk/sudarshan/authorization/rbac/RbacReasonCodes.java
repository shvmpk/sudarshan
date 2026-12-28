package com.shvmpk.sudarshan.authorization.rbac;

/**
 * Safe, non-sensitive RBAC reason codes for logs and audit events.
 *
 * <p>
 * Role and permission identifiers are application-defined and are never interpolated into
 * reason codes.
 * </p>
 */
public final class RbacReasonCodes {

	/** All required roles were satisfied. */
	public static final String ROLE_REQUIREMENT_SATISFIED = "ROLE_REQUIREMENT_SATISFIED";

	/** At least one required role was not satisfied. */
	public static final String ROLE_REQUIRED_MISSING = "ROLE_REQUIRED_MISSING";

	/** None of the any-of required roles were satisfied. */
	public static final String ROLE_ANY_REQUIRED_MISSING = "ROLE_ANY_REQUIRED_MISSING";

	/** All required permissions were satisfied through role mappings. */
	public static final String ROLE_PERMISSION_SATISFIED = "ROLE_PERMISSION_SATISFIED";

	/** At least one required permission was not mapped to an effective role. */
	public static final String ROLE_PERMISSION_MISSING = "ROLE_PERMISSION_MISSING";

	/** The request carried no role or permission requirement owned by RBAC. */
	public static final String ROLE_REQUIREMENT_NOT_APPLICABLE = "ROLE_REQUIREMENT_NOT_APPLICABLE";

	/** A trusted role source returned an invalid result or failed. */
	public static final String ROLE_SOURCE_FAILED = "ROLE_SOURCE_FAILED";

	/** A trusted permission source returned an invalid result or failed. */
	public static final String PERMISSION_SOURCE_FAILED = "PERMISSION_SOURCE_FAILED";

	/** RBAC evaluation failed unexpectedly. */
	public static final String ROLE_EVALUATION_FAILED = "ROLE_EVALUATION_FAILED";

	/** Programmatic/method role guard evaluation failed closed. */
	public static final String ROLE_GUARD_FAILED = "ROLE_GUARD_FAILED";

	private RbacReasonCodes() {
	}

}
