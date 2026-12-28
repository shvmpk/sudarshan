package com.shvmpk.sudarshan.multitenancy;

/**
 * Safe, non-sensitive reason codes emitted by multi-tenancy resolution, isolation, and
 * lifecycle operations.
 */
public final class TenantReasonCodes {

	public static final String TENANT_REQUIRED = "TENANT_REQUIRED";

	public static final String TENANT_RESOLUTION_FAILED = "TENANT_RESOLUTION_FAILED";

	public static final String TENANT_AMBIGUOUS = "TENANT_AMBIGUOUS";

	public static final String TENANT_ACCESS_DENIED = "TENANT_ACCESS_DENIED";

	public static final String TENANT_CONTEXT_MISMATCH = "TENANT_CONTEXT_MISMATCH";

	public static final String TENANT_MATCHED = "TENANT_MATCHED";

	public static final String TENANT_NOT_FOUND = "TENANT_NOT_FOUND";

	public static final String TENANT_ALREADY_EXISTS = "TENANT_ALREADY_EXISTS";

	public static final String TENANT_INVALID = "TENANT_INVALID";

	public static final String TENANT_INACTIVE = "TENANT_INACTIVE";

	public static final String TENANT_STORAGE_FAILED = "TENANT_STORAGE_FAILED";

	private TenantReasonCodes() {
	}

}
