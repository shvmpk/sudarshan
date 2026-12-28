package com.shvmpk.sudarshan.authorization.rbac;

/**
 * Trusted origin of a role identity.
 *
 * <p>
 * Realm and client roles are distinguished so a client role never satisfies a realm-role
 * requirement and roles from unconfigured clients are not accepted. Configured roles come
 * from explicitly registered trusted role sources.
 * </p>
 */
public enum RoleScope {

	/** Realm-level role from a trusted realm claim or source. */
	REALM,

	/** Client-level role bound to a specific client identifier. */
	CLIENT,

	/** Role supplied by an explicitly configured trusted source. */
	CONFIGURED

}
