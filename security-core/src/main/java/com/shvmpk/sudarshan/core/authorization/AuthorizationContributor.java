package com.shvmpk.sudarshan.core.authorization;

/**
 * Extension point for authorization strategies such as RBAC, groups,
 * permissions, ABAC, and policy engines.
 *
 * <p>Contributors return {@link DecisionOutcome#ALLOW},
 * {@link DecisionOutcome#DENY}, or {@link DecisionOutcome#ABSTAIN}. A missing
 * requirement must abstain, never allow. Implementations must not return
 * {@code null}; failures must be handled fail-closed by the coordinator.</p>
 */
@FunctionalInterface
public interface AuthorizationContributor {

	/**
	 * Evaluates this contributor's requirement against the request.
	 *
	 * @param request immutable authorization request
	 * @return contributor decision
	 */
	AuthorizationDecision evaluate(AuthorizationRequest request);
}
