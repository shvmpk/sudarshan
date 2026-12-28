package com.shvmpk.sudarshan.authorization.groups;

/**
 * Safe, non-sensitive group authorization reason codes for logs and audit events.
 *
 * <p>
 * Group and role identifiers are application-defined and are never interpolated into
 * reason codes.
 * </p>
 */
public final class GroupReasonCodes {

	/** All required groups were satisfied. */
	public static final String GROUP_REQUIREMENT_SATISFIED = "GROUP_REQUIREMENT_SATISFIED";

	/** At least one required group was not satisfied. */
	public static final String GROUP_REQUIRED_MISSING = "GROUP_REQUIRED_MISSING";

	/** All required roles were satisfied by group-to-role mappings. */
	public static final String GROUP_ROLE_SATISFIED = "GROUP_ROLE_SATISFIED";

	/** Group mappings did not satisfy the required roles. */
	public static final String GROUP_ROLE_NOT_GRANTED = "GROUP_ROLE_NOT_GRANTED";

	/** All required permissions were satisfied by group-to-permission mappings. */
	public static final String GROUP_PERMISSION_SATISFIED = "GROUP_PERMISSION_SATISFIED";

	/** Group mappings did not satisfy the required permissions. */
	public static final String GROUP_PERMISSION_NOT_GRANTED = "GROUP_PERMISSION_NOT_GRANTED";

	/** The request carried no group, role, or permission requirement owned by groups. */
	public static final String GROUP_REQUIREMENT_NOT_APPLICABLE = "GROUP_REQUIREMENT_NOT_APPLICABLE";

	/** A trusted group membership source returned an invalid result or failed. */
	public static final String GROUP_SOURCE_FAILED = "GROUP_SOURCE_FAILED";

	/** Group evaluation failed unexpectedly. */
	public static final String GROUP_EVALUATION_FAILED = "GROUP_EVALUATION_FAILED";

	/** Programmatic/method group guard evaluation failed closed. */
	public static final String GROUP_GUARD_FAILED = "GROUP_GUARD_FAILED";

	private GroupReasonCodes() {
	}

}
