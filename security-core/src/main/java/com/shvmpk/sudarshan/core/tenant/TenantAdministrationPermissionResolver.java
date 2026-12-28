package com.shvmpk.sudarshan.core.tenant;

/**
 * Application-supplied mapping from {@link TenantAdministrationOperation} to an explicit
 * permission requirement.
 */
@FunctionalInterface
public interface TenantAdministrationPermissionResolver {

	TenantAdministrationPermissionRequirement resolve(TenantAdministrationOperation operation);

}
