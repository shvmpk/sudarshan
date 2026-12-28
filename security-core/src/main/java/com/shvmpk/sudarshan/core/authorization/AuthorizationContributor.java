package com.shvmpk.sudarshan.core.authorization;

/**
 * Extension point for authorization strategies such as RBAC, groups, permissions, ABAC,
 * and policy engines.
 *
 * <p>
 * Contributors return {@link DecisionOutcome#ALLOW}, {@link DecisionOutcome#DENY}, or
 * {@link DecisionOutcome#ABSTAIN}. A contributor abstains when its requirement is not
 * applicable. An applicable requirement with a missing required provider or attribute, or
 * any other evaluation failure, must deny; it must never allow or silently abstain into
 * an allow. Implementations must not return {@code null}; the coordinator converts
 * failures and {@code null} decisions to deny.
 * </p>
 */
@FunctionalInterface
public interface AuthorizationContributor {

	/**
	 * Evaluates this contributor's requirement against the request.
	 * @param request immutable authorization request
	 * @return contributor decision
	 */
	AuthorizationDecision evaluate(AuthorizationRequest request);

}
