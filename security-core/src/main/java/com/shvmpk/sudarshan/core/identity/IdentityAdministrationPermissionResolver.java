package com.shvmpk.sudarshan.core.identity;

/**
 * Application-supplied mapping from administrative identity operations to explicit
 * authorization requirements.
 *
 * <p>
 * Every operation exposed by the framework must be mapped to application defined
 * resource, action, and permission identifiers. Returning {@code null}, failing, or
 * omitting this bean denies the operation closed; no default permission catalog is
 * provided by the framework.
 * </p>
 */
@FunctionalInterface
public interface IdentityAdministrationPermissionResolver {

	/**
	 * Resolves the explicit authorization requirement for an operation.
	 * @param operation administrative operation
	 * @return non-null requirement with at least one permission
	 */
	IdentityAdministrationPermissionRequirement resolve(IdentityAdministrationOperation operation);

}
