package com.shvmpk.sudarshan.core.tenant;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Extension point for tenant isolation adapters.
 *
 * <p>
 * An implementation maps a validated tenant context to the discriminator, schema, or
 * database routing key required by its {@link TenantIsolationMode}. Isolation enforcement
 * is mandatory and cross-tenant access is denied by default.
 * </p>
 */
public interface TenantIsolationStrategy {

	/**
	 * Returns the isolation mode implemented by this strategy.
	 * @return isolation mode
	 */
	TenantIsolationMode mode();

	/**
	 * Resolves the storage isolation key for a validated tenant.
	 *
	 * <p>
	 * For shared schema this is the mandatory tenant discriminator; for schema-per-tenant
	 * it is the tenant schema; for database-per-tenant it is the tenant database key.
	 * </p>
	 * @param tenant validated tenant context
	 * @return non-blank isolation key
	 */
	String resolveIsolationKey(TenantContext tenant);

}
