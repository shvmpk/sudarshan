package com.shvmpk.sudarshan.authorization.ownership;

/**
 * Safe, non-sensitive ownership reason codes for logs and audit events.
 */
public final class OwnershipReasonCodes {

	/** The principal owns the requested resource. */
	public static final String OWNERSHIP_SATISFIED = "OWNERSHIP_SATISFIED";

	/** The principal does not own the requested resource. */
	public static final String OWNERSHIP_REQUIRED_MISSING = "OWNERSHIP_REQUIRED_MISSING";

	/** The request carried no ownership requirement. */
	public static final String OWNERSHIP_REQUIREMENT_NOT_APPLICABLE = "OWNERSHIP_REQUIREMENT_NOT_APPLICABLE";

	/** No ownership resolver is configured while ownership is required. */
	public static final String OWNERSHIP_UNAVAILABLE = "OWNERSHIP_UNAVAILABLE";

	/** Ownership evaluation failed unexpectedly. */
	public static final String OWNERSHIP_EVALUATION_FAILED = "OWNERSHIP_EVALUATION_FAILED";

	private OwnershipReasonCodes() {
	}

}
