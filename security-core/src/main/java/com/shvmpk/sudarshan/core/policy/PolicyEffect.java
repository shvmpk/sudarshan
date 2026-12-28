package com.shvmpk.sudarshan.core.policy;

/**
 * Effect applied when a policy matches an authorization request.
 */
public enum PolicyEffect {

	/** The matching policy permits access. */
	ALLOW,

	/** The matching policy denies access. */
	DENY

}
