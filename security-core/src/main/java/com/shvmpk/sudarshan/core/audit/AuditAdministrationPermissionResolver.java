package com.shvmpk.sudarshan.core.audit;

/**
 * Application-supplied mapping from {@link AuditAdministrationOperation} to an explicit
 * authorization requirement.
 */
@FunctionalInterface
public interface AuditAdministrationPermissionResolver {

	AuditAdministrationPermissionRequirement resolve(AuditAdministrationOperation operation);

}
