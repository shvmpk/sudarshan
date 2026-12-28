package com.shvmpk.sudarshan.core.authorization;

/**
 * Result produced by an authorization contributor.
 */
public enum DecisionOutcome {

	/** The contributor explicitly allows the request. */
	ALLOW,

	/** The contributor explicitly denies the request. */
	DENY,

	/** The contributor has no applicable requirement for the request. */
	ABSTAIN

}
