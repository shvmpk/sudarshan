package com.shvmpk.sudarshan.core.authorization;

/**
 * Central deny-by-default authorization entry point.
 *
 * <p>
 * Endpoint and method authorization delegate to a single coordinator rather than
 * duplicating RBAC, group, permission, ABAC, or policy checks in controllers and
 * services. Implementations must evaluate every applicable contributor, combine decisions
 * fail-closed, and never return {@code null}.
 * </p>
 *
 * <p>
 * Applications may replace the framework default with a custom bean when they need
 * different coordination behavior.
 * </p>
 */
@FunctionalInterface
public interface AuthorizationCoordinator {

	/**
	 * Evaluates an authorization request.
	 * @param request immutable authorization request
	 * @return a non-null decision carrying safe, non-sensitive reason codes
	 */
	AuthorizationDecision authorize(AuthorizationRequest request);

}
