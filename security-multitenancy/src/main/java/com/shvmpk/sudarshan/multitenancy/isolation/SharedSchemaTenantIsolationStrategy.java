package com.shvmpk.sudarshan.multitenancy.isolation;

import java.util.Objects;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationStrategy;

/**
 * Shared-schema isolation adapter using a mandatory tenant discriminator.
 */
public final class SharedSchemaTenantIsolationStrategy implements TenantIsolationStrategy {

	@Override
	public TenantIsolationMode mode() {
		return TenantIsolationMode.SHARED_SCHEMA;
	}

	@Override
	public String resolveIsolationKey(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return tenant.tenantId();
	}

	/**
	 * Verifies that an accessed row's tenant discriminator matches the active validated
	 * tenant. Throws {@link SecurityErrorCode#TENANT_ACCESS_DENIED} on any mismatch or
	 * missing tenant.
	 * @param activeTenant active validated tenant
	 * @param rowTenantId discriminator stored on the target row
	 */
	public void assertSameTenant(TenantContext activeTenant, String rowTenantId) {
		if (activeTenant == null || rowTenantId == null || !activeTenant.tenantId().equals(rowTenantId)) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
	}

}
