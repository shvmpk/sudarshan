package com.shvmpk.sudarshan.core.attribute;

import java.util.Map;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Extension point for resolving ABAC or policy attributes for an authorization
 * request.
 *
 * <p>Implementations must return a non-null map (an empty map when not
 * applicable), must not trust unvalidated client input, and must not place
 * secrets or tokens in returned attributes. Failures are handled fail-closed by
 * the calling authorization component.</p>
 */
@FunctionalInterface
public interface AttributeProvider {

	/**
	 * Resolves attributes for the given request.
	 *
	 * @param request immutable authorization request
	 * @return resolved attributes, or an empty map when not applicable
	 */
	Map<String, Object> provideAttributes(AuthorizationRequest request);
}
