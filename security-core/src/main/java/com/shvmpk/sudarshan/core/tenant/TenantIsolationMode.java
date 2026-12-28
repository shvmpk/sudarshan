package com.shvmpk.sudarshan.core.tenant;

/**
 * Supported tenant data isolation strategies.
 */
public enum TenantIsolationMode {

	/** Shared schema with a mandatory tenant discriminator. */
	SHARED_SCHEMA,

	/** Separate database schema per tenant. */
	SCHEMA_PER_TENANT,

	/** Separate database per tenant. */
	DATABASE_PER_TENANT

}
