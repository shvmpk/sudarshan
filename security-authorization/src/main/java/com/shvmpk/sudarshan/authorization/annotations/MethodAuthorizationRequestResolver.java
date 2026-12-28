package com.shvmpk.sudarshan.authorization.annotations;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;

/**
 * Builds the base {@link AuthorizationRequest} for a secure method invocation.
 *
 * <p>
 * Applications may replace the default resolver to supply tenant, application, resource
 * identifier, or trusted attributes. Values must come from trusted framework or
 * application data, never unvalidated client input.
 * </p>
 */
@FunctionalInterface
public interface MethodAuthorizationRequestResolver {

	/**
	 * Resolves the base authorization request.
	 * @param principal authenticated principal
	 * @param invocation intercepted method invocation
	 * @return authorization request; must not be {@code null}
	 */
	AuthorizationRequest resolve(AuthenticationContext principal, MethodInvocation invocation);

}
