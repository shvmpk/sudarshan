package com.shvmpk.sudarshan.multitenancy.isolation;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

/**
 * Thread-safe registry mapping tenant database routing keys to isolated
 * {@link DataSource} instances for database-per-tenant isolation.
 */
public final class TenantDataSourceRegistry {

	private final Map<String, DataSource> dataSources = new ConcurrentHashMap<>();

	/**
	 * Registers a dedicated data source for a tenant key.
	 * @param tenantKey tenant identifier or routing key
	 * @param dataSource tenant data source
	 */
	public void register(String tenantKey, DataSource dataSource) {
		if (tenantKey == null || tenantKey.isBlank()) {
			throw new IllegalArgumentException("tenantKey must not be blank");
		}
		Objects.requireNonNull(dataSource, "dataSource must not be null");
		this.dataSources.put(tenantKey, dataSource);
	}

	/**
	 * Unregisters a tenant data source.
	 * @param tenantKey tenant key
	 * @return removed data source, if present
	 */
	public Optional<DataSource> unregister(String tenantKey) {
		return Optional.ofNullable(this.dataSources.remove(tenantKey));
	}

	/**
	 * Looks up the data source for {@code tenantKey}.
	 * @param tenantKey tenant key
	 * @return optional data source
	 */
	public Optional<DataSource> find(String tenantKey) {
		return Optional.ofNullable(this.dataSources.get(tenantKey));
	}

	/**
	 * Resolves the tenant data source or fails closed with
	 * {@link SecurityErrorCode#TENANT_ACCESS_DENIED}.
	 * @param tenantKey tenant key
	 * @return tenant data source
	 */
	public DataSource require(String tenantKey) {
		DataSource found = this.dataSources.get(tenantKey);
		if (found == null) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		return found;
	}

	/**
	 * Returns an immutable snapshot of all registered tenant data sources.
	 * @return snapshot map
	 */
	public Map<Object, Object> asTargetMap() {
		return Map.copyOf(this.dataSources);
	}

}
