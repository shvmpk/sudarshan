package com.shvmpk.sudarshan.abac;

/**
 * Safe, non-sensitive reason codes emitted by ABAC evaluation.
 */
public final class AbacReasonCodes {

	/** No ABAC requirement applies to the request. */
	public static final String REQUIREMENT_NOT_APPLICABLE = "ABAC_REQUIREMENT_NOT_APPLICABLE";

	/** All applicable ABAC requirements were satisfied. */
	public static final String REQUIREMENT_SATISFIED = "ABAC_REQUIREMENT_SATISFIED";

	/** A condition references an unregistered or unresolved attribute. */
	public static final String ATTRIBUTE_MISSING = "ABAC_ATTRIBUTE_MISSING";

	/** A resolved attribute value does not match its registered value type. */
	public static final String ATTRIBUTE_INVALID = "ABAC_ATTRIBUTE_INVALID";

	/** Attribute resolution failed unexpectedly. */
	public static final String ATTRIBUTE_RESOLUTION_FAILED = "ABAC_ATTRIBUTE_RESOLUTION_FAILED";

	/** A configured custom attribute provider returned invalid output or failed. */
	public static final String PROVIDER_FAILED = "ABAC_PROVIDER_FAILED";

	/** Ownership resolution failed while evaluating ownership attributes. */
	public static final String OWNERSHIP_RESOLUTION_FAILED = "ABAC_OWNERSHIP_RESOLUTION_FAILED";

	/** A required condition evaluated to false. */
	public static final String CONDITION_NOT_SATISFIED = "ABAC_CONDITION_NOT_SATISFIED";

	/** A custom condition has no matching registered evaluator. */
	public static final String EVALUATOR_UNAVAILABLE = "ABAC_EVALUATOR_UNAVAILABLE";

	/** Requirement or condition evaluation failed unexpectedly. */
	public static final String EVALUATION_FAILED = "ABAC_EVALUATION_FAILED";

	private AbacReasonCodes() {
	}

}
