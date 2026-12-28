package com.shvmpk.sudarshan.abac.attribute;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Resolves registered ABAC attributes for an authorization request.
 *
 * <p>
 * Implementations must read only trusted framework or application context, must validate
 * values against registered types, and must fail closed on invalid or failing providers.
 * </p>
 */
@FunctionalInterface
public interface AbacAttributeResolver {

	/**
	 * Resolves registered attributes for the request.
	 * @param request immutable authorization request
	 * @return resolved attributes; never {@code null}
	 */
	AbacResolvedAttributes resolve(AuthorizationRequest request);

}
