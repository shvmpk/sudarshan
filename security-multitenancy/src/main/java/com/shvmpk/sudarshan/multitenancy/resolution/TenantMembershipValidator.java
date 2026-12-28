package com.shvmpk.sudarshan.multitenancy.resolution;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Verifies that an authenticated principal is authorized to operate within a candidate
 * tenant resolved from headers, subdomains, or custom inputs.
 */
@FunctionalInterface
public interface TenantMembershipValidator {

	/**
	 * Returns {@code true} only when {@code authentication} is authorized for
	 * {@code candidateTenant}.
	 * @param authentication validated authentication context
	 * @param candidateTenant resolved candidate tenant
	 * @return {@code true} when membership is verified
	 */
	boolean isMember(AuthenticationContext authentication, TenantContext candidateTenant);

}
