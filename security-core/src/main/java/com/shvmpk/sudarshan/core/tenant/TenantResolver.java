package com.shvmpk.sudarshan.core.tenant;

import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Extension point for tenant resolution strategies such as validated token claims,
 * subdomains, validated custom headers, or application-specific rules.
 *
 * <p>
 * Implementations must validate client-supplied tenant identifiers against the
 * authenticated identity and authorized tenant context. A resolver returns an empty
 * result when it does not apply. Missing or ambiguous resolution is denied by the tenant
 * resolution chain.
 * </p>
 */
@FunctionalInterface
public interface TenantResolver {

	/**
	 * Attempts to resolve a tenant for the request.
	 * @param request immutable resolution input
	 * @return resolved tenant context, or empty when not applicable or absent
	 */
	Optional<TenantContext> resolve(TenantResolutionRequest request);

}
