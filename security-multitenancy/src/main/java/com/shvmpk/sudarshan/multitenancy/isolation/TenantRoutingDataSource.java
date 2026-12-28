package com.shvmpk.sudarshan.multitenancy.isolation;

import java.util.Objects;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;

import org.springframework.jdbc.datasource.lookup.AbstractRoutingDataSource;

/**
 * Fail-closed Spring {@link AbstractRoutingDataSource} for database-per-tenant isolation.
 *
 * <p>
 * Never configures a default fallback target data source: missing or unregistered tenants
 * always fail closed instead of querying another tenant's database.
 * </p>
 */
public final class TenantRoutingDataSource extends AbstractRoutingDataSource {

	private final TenantContextAccessor tenantContextAccessor;

	private final TenantDataSourceRegistry registry;

	public TenantRoutingDataSource(TenantContextAccessor tenantContextAccessor, TenantDataSourceRegistry registry) {
		this.tenantContextAccessor = Objects.requireNonNull(tenantContextAccessor,
				"tenantContextAccessor must not be null");
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		setLenientFallback(false);
		setTargetDataSources(registry.asTargetMap());
	}

	@Override
	protected Object determineCurrentLookupKey() {
		TenantContext tenant = this.tenantContextAccessor.current()
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED));
		return tenant.tenantId();
	}

	@Override
	protected DataSource determineTargetDataSource() {
		String key = (String) determineCurrentLookupKey();
		return this.registry.require(key);
	}

	@Override
	public void afterPropertiesSet() {
		// Registry lookups are dynamic and strictly fail closed without a static target
		// map.
	}

}
