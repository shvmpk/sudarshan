package com.shvmpk.sudarshan.core.authorization;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

/**
 * Optional application-supplied predicate determining whether a validated principal is
 * authorized to execute platform-wide administrative operations (such as tenant
 * registration, tenant listing/deletion, full audit chain verification, or audit
 * retention purges) when multi-tenancy is active.
 *
 * <p>
 * No platform-admin role or claim is hardcoded in Sudarshan. When absent, tenant-scoped
 * callers are denied platform-wide operations fail closed.
 * </p>
 */
@FunctionalInterface
public interface PlatformAdministrationAuthorizer {

	/**
	 * Returns {@code true} only when the authenticated principal may act at platform
	 * scope.
	 * @param principal validated authentication context
	 * @return {@code true} if platform scope is allowed
	 */
	boolean isPlatformAdmin(AuthenticationContext principal);

	/** Default fail-closed implementation denying platform-wide scope. */
	PlatformAdministrationAuthorizer DENY_ALL = principal -> false;

}
