package com.shvmpk.sudarshan.authorization.permissions;

/**
 * Safe, non-sensitive permission reason codes for logs and audit events.
 *
 * <p>
 * Permission, resource, action, tenant, and application identifiers are
 * application-defined and are never interpolated into reason codes.
 * </p>
 */
public final class PermissionReasonCodes {

	/** All required permissions were defined and granted. */
	public static final String PERMISSION_REQUIREMENT_SATISFIED = "PERMISSION_REQUIREMENT_SATISFIED";

	/** At least one required permission is not defined for the request scope. */
	public static final String PERMISSION_UNKNOWN = "PERMISSION_UNKNOWN";

	/** A defined permission does not apply to the requested resource and action. */
	public static final String PERMISSION_NOT_APPLICABLE = "PERMISSION_NOT_APPLICABLE";

	/** At least one required permission was not granted. */
	public static final String PERMISSION_REQUIRED_MISSING = "PERMISSION_REQUIRED_MISSING";

	/** The request carried no required or resolvable permission. */
	public static final String PERMISSION_REQUIREMENT_NOT_APPLICABLE = "PERMISSION_REQUIREMENT_NOT_APPLICABLE";

	/** A trusted permission grant source returned an invalid result or failed. */
	public static final String PERMISSION_SOURCE_FAILED = "PERMISSION_SOURCE_FAILED";

	/** Permission evaluation failed unexpectedly. */
	public static final String PERMISSION_EVALUATION_FAILED = "PERMISSION_EVALUATION_FAILED";

	/** Programmatic/method permission guard evaluation failed closed. */
	public static final String PERMISSION_GUARD_FAILED = "PERMISSION_GUARD_FAILED";

	private PermissionReasonCodes() {
	}

}
