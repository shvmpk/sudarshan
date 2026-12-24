package com.shvmpk.sudarshan.policy;

/**
 * Safe, non-sensitive reason codes emitted by policy validation, lifecycle,
 * and evaluation operations.
 */
public final class PolicyReasonCodes {

	/** No active policy applies to the request. */
	public static final String POLICY_NOT_APPLICABLE = "POLICY_NOT_APPLICABLE";

	/** An active policy allowed the request. */
	public static final String POLICY_ALLOWED = "POLICY_ALLOWED";

	/** An active policy denied the request. */
	public static final String POLICY_DENIED = "POLICY_DENIED";

	/** A stored or submitted policy definition is malformed or invalid. */
	public static final String POLICY_INVALID = "POLICY_INVALID";

	/** Policy storage could not be read or updated safely. */
	public static final String POLICY_STORAGE_FAILED = "POLICY_STORAGE_FAILED";

	/** Policy evaluation failed unexpectedly and was denied. */
	public static final String POLICY_EVALUATION_FAILED = "POLICY_EVALUATION_FAILED";

	/** No configured policy engine was available for evaluation. */
	public static final String POLICY_ENGINE_UNAVAILABLE = "POLICY_ENGINE_UNAVAILABLE";

	/** A policy condition referenced an attribute that was not resolved. */
	public static final String POLICY_ATTRIBUTE_MISSING = "POLICY_ATTRIBUTE_MISSING";

	/** A resolved attribute or condition operand had an invalid type. */
	public static final String POLICY_ATTRIBUTE_INVALID = "POLICY_ATTRIBUTE_INVALID";

	/** A policy with the same identifier already exists. */
	public static final String POLICY_ALREADY_EXISTS = "POLICY_ALREADY_EXISTS";

	/** The requested policy or policy version does not exist. */
	public static final String POLICY_NOT_FOUND = "POLICY_NOT_FOUND";

	private PolicyReasonCodes() {
	}

}
