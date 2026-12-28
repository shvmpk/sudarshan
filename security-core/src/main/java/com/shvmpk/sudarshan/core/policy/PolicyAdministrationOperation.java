package com.shvmpk.sudarshan.core.policy;

import com.shvmpk.sudarshan.core.audit.AuditCategory;

/**
 * Administrative operations exposed for dynamic policy management.
 *
 * <p>
 * Consuming applications map each operation to explicit application-defined resources,
 * actions, and permissions via {@link PolicyAdministrationPermissionResolver}.
 * </p>
 */
public enum PolicyAdministrationOperation {

	POLICY_CREATE("POLICY_CREATE", true), POLICY_UPDATE("POLICY_UPDATE", true), POLICY_READ("POLICY_READ", false),
	POLICY_LIST("POLICY_LIST", false), POLICY_HISTORY_READ("POLICY_HISTORY_READ", false),
	POLICY_VERSION_READ("POLICY_VERSION_READ", false), POLICY_ACTIVATE("POLICY_ACTIVATE", true),
	POLICY_ROLLBACK("POLICY_ROLLBACK", true), POLICY_DEACTIVATE("POLICY_DEACTIVATE", true),
	POLICY_DELETE("POLICY_DELETE", true), POLICY_SIMULATE("POLICY_SIMULATE", false), POLICY_TEST("POLICY_TEST", false);

	private final String auditAction;

	private final boolean mutating;

	PolicyAdministrationOperation(String auditAction, boolean mutating) {
		this.auditAction = auditAction;
		this.mutating = mutating;
	}

	/**
	 * Returns the safe audit category for policy administration events.
	 * @return {@link AuditCategory#POLICY}
	 */
	public AuditCategory auditCategory() {
		return AuditCategory.POLICY;
	}

	/**
	 * Returns the safe audit action label for this operation.
	 * @return audit action label
	 */
	public String auditAction() {
		return this.auditAction;
	}

	/**
	 * Indicates whether this operation mutates stored policy state.
	 * @return {@code true} for state-changing operations
	 */
	public boolean isMutating() {
		return this.mutating;
	}

}
