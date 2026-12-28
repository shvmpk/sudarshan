package com.shvmpk.sudarshan.core.tenant;

import com.shvmpk.sudarshan.core.audit.AuditCategory;

/**
 * Administrative operations exposed for tenant lifecycle management.
 */
public enum TenantAdministrationOperation {

	TENANT_CREATE("TENANT_CREATE", true), TENANT_READ("TENANT_READ", false), TENANT_LIST("TENANT_LIST", false),
	TENANT_UPDATE("TENANT_UPDATE", true), TENANT_ACTIVATE("TENANT_ACTIVATE", true),
	TENANT_SUSPEND("TENANT_SUSPEND", true), TENANT_DEACTIVATE("TENANT_DEACTIVATE", true),
	TENANT_DELETE("TENANT_DELETE", true);

	private final String auditAction;

	private final boolean mutating;

	TenantAdministrationOperation(String auditAction, boolean mutating) {
		this.auditAction = auditAction;
		this.mutating = mutating;
	}

	public AuditCategory auditCategory() {
		return AuditCategory.TENANT;
	}

	public String auditAction() {
		return this.auditAction;
	}

	public boolean isMutating() {
		return this.mutating;
	}

}
