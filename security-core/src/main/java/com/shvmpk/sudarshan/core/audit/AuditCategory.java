package com.shvmpk.sudarshan.core.audit;

/**
 * Standardized categories for security audit events.
 */
public enum AuditCategory {

	AUTHENTICATION,
	AUTHORIZATION,
	MFA,
	USER,
	ROLE,
	GROUP,
	PERMISSION,
	POLICY,
	TENANT,
	ADMINISTRATIVE,
	IDENTITY_PROVIDER,
	SESSION
}
