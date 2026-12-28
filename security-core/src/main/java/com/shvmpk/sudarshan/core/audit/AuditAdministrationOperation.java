package com.shvmpk.sudarshan.core.audit;

/**
 * Administrative operations exposed for querying, verifying, exporting, and applying
 * retention to audit records.
 */
public enum AuditAdministrationOperation {

	AUDIT_READ("AUDIT_READ", false), AUDIT_VERIFY("AUDIT_VERIFY", false), AUDIT_EXPORT("AUDIT_EXPORT", false),
	AUDIT_RETENTION_PURGE("AUDIT_RETENTION_PURGE", true);

	private final String auditAction;

	private final boolean mutating;

	AuditAdministrationOperation(String auditAction, boolean mutating) {
		this.auditAction = auditAction;
		this.mutating = mutating;
	}

	public AuditCategory auditCategory() {
		return AuditCategory.ADMINISTRATIVE;
	}

	public String auditAction() {
		return this.auditAction;
	}

	public boolean isMutating() {
		return this.mutating;
	}

}
