package com.shvmpk.sudarshan.multitenancy.isolation;

import java.util.Objects;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationStrategy;

/**
 * Database-per-tenant isolation adapter backed by a {@link TenantDataSourceRegistry}.
 *
 * <p>
 * Never falls back to a shared/default data source when tenant context is absent or
 * unregistered — always fails closed.
 * </p>
 */
public final class DatabasePerTenantIsolationStrategy implements TenantIsolationStrategy {

	private final TenantDataSourceRegistry registry;

	public DatabasePerTenantIsolationStrategy(TenantDataSourceRegistry registry) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
	}

	@Override
	public TenantIsolationMode mode() {
		return TenantIsolationMode.DATABASE_PER_TENANT;
	}

	@Override
	public String resolveIsolationKey(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		if (this.registry.find(tenant.tenantId()).isEmpty()) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		return tenant.tenantId();
	}

	/**
	 * Resolves the dedicated {@link DataSource} for the current tenant context, failing
	 * closed when missing or unknown.
	 * @param accessor tenant context accessor
	 * @return isolated tenant data source
	 */
	public DataSource resolveDataSource(TenantContextAccessor accessor) {
		Objects.requireNonNull(accessor, "accessor must not be null");
		TenantContext tenant = accessor.current()
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED));
		return this.registry.require(tenant.tenantId());
	}

}
