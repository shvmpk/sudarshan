package com.shvmpk.sudarshan.core.context;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable, validated tenant identity resolved for the current operation.
 *
 * @param tenantId canonical tenant identifier
 */
public record TenantContext(String tenantId) {

	public TenantContext {
		tenantId = ImmutableData.requireText(tenantId, "tenantId", 255);
	}

	public static TenantContext of(String tenantId) {
		return new TenantContext(tenantId);
	}

	@Override
	public String toString() {
		return "TenantContext[tenantId=" + tenantId + "]";
	}
}
