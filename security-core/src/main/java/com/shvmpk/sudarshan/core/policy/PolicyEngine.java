package com.shvmpk.sudarshan.core.policy;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Pluggable policy evaluation contract.
 *
 * <p>
 * Implementations evaluate active policies applicable to the request and return
 * {@code ALLOW}, {@code DENY}, or {@code ABSTAIN} with safe reason codes. Provider
 * failures and malformed external responses must fail closed and must never result in an
 * allow.
 * </p>
 */
@FunctionalInterface
public interface PolicyEngine {

	/**
	 * Evaluates policy for an authorization request.
	 * @param request immutable authorization request
	 * @return policy evaluation decision
	 */
	AuthorizationDecision evaluate(AuthorizationRequest request);

}
