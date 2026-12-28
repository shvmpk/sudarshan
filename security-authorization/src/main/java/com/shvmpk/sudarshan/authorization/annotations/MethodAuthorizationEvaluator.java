package com.shvmpk.sudarshan.authorization.annotations;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;

/**
 * Evaluates framework authorization annotations for a secure method invocation.
 *
 * <p>
 * Implementations must delegate to the central authorization coordinator and fail closed:
 * a {@code null} or non-allowing decision, a missing principal, invalid annotation
 * values, or any evaluation failure denies. The framework default is replaceable by
 * supplying an application bean of this type.
 * </p>
 */
@FunctionalInterface
public interface MethodAuthorizationEvaluator {

	/**
	 * Evaluates authorization annotations on the invocation.
	 * @param principal authenticated principal
	 * @param invocation intercepted method invocation
	 * @return authorization decision; never {@code null}
	 */
	AuthorizationDecision evaluate(AuthenticationContext principal, MethodInvocation invocation);

}
