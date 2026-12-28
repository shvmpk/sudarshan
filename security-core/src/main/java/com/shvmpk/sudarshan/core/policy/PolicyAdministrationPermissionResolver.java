package com.shvmpk.sudarshan.core.policy;

/**
 * Application-supplied mapping from {@link PolicyAdministrationOperation} to an explicit
 * authorization requirement.
 *
 * <p>
 * No default policy-administration permission catalog is bundled in the framework.
 * Returning {@code null} or throwing denies access.
 * </p>
 */
@FunctionalInterface
public interface PolicyAdministrationPermissionResolver {

	/**
	 * Resolves the explicit permission requirement for an operation.
	 * @param operation policy administration operation
	 * @return explicit requirement
	 */
	PolicyAdministrationPermissionRequirement resolve(PolicyAdministrationOperation operation);

}
