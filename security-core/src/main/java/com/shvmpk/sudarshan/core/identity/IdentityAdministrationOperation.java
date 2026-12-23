package com.shvmpk.sudarshan.core.identity;

import com.shvmpk.sudarshan.core.audit.AuditCategory;

/**
 * Administrative identity-management operations exposed by framework admin
 * APIs.
 *
 * <p>These identifiers describe framework operations only. The framework
 * hardcodes no permission, resource, action, role, tenant, or application
 * identifiers; applications map each operation to explicit permissions and
 * resource/action definitions through
 * {@link IdentityAdministrationPermissionResolver}.</p>
 */
public enum IdentityAdministrationOperation {

	USER_REGISTER,

	USER_INVITE,

	USER_FIND_BY_ID,

	USER_FIND_BY_USERNAME,

	USER_SEARCH,

	USER_PROFILE_READ,

	USER_PROFILE_UPDATE,

	USER_ACTIVATE,

	USER_DEACTIVATE,

	USER_STATUS_READ,

	USER_METADATA_READ,

	USER_METADATA_UPDATE,

	USER_ROLES_READ,

	USER_ROLE_ASSIGN_REALM,

	USER_ROLE_REMOVE_REALM,

	USER_ROLE_ASSIGN_CLIENT,

	USER_ROLE_REMOVE_CLIENT,

	USER_GROUPS_READ,

	USER_GROUP_ASSIGN,

	USER_GROUP_REMOVE,

	USER_SYNC,

	USER_DELETE,

	ROLE_CREATE_REALM,

	ROLE_DELETE_REALM,

	ROLE_FIND_REALM,

	ROLE_CREATE_CLIENT,

	ROLE_DELETE_CLIENT,

	ROLE_FIND_CLIENT,

	GROUP_CREATE,

	GROUP_DELETE,

	GROUP_FIND;

	/**
	 * Returns the stable action label used in audit events for this operation.
	 * @return audit action label
	 */
	public String auditAction() {
		return "IDENTITY_" + name();
	}

	/**
	 * Returns the audit category corresponding to the administered identity
	 * area.
	 * @return audit category
	 */
	public AuditCategory auditCategory() {
		String operation = name();
		if (operation.startsWith("USER_")) {
			return AuditCategory.USER;
		}
		if (operation.startsWith("ROLE_")) {
			return AuditCategory.ROLE;
		}
		return AuditCategory.GROUP;
	}

}
