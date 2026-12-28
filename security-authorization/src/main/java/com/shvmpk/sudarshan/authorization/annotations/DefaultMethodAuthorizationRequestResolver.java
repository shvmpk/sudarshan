package com.shvmpk.sudarshan.authorization.annotations;

import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;

/**
 * Default method authorization request resolver deriving a resource type from the target
 * class name and an action from the invoked method name.
 *
 * <p>
 * Annotations may override the resource and action explicitly. For business-specific
 * resource identifiers or tenant/application scope, applications should supply a custom
 * {@link MethodAuthorizationRequestResolver} bean.
 * </p>
 */
public final class DefaultMethodAuthorizationRequestResolver implements MethodAuthorizationRequestResolver {

	@Override
	public AuthorizationRequest resolve(AuthenticationContext principal, MethodInvocation invocation) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(invocation, "invocation must not be null");
		Class<?> targetClass = targetClass(invocation);
		Resource resource = Resource.of(targetClass.getName());
		Action action = Action.of(invocation.getMethod().getName());
		return AuthorizationRequest.builder(principal, resource, action).build();
	}

	private static Class<?> targetClass(MethodInvocation invocation) {
		Object target = invocation.getThis();
		if (target != null) {
			Class<?> targetClass = AopUtils.getTargetClass(target);
			if (targetClass != null) {
				return targetClass;
			}
		}
		return invocation.getMethod().getDeclaringClass();
	}

}
