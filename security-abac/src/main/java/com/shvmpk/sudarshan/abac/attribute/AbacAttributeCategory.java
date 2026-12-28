package com.shvmpk.sudarshan.abac.attribute;

/**
 * Context source category for an ABAC attribute.
 *
 * <p>
 * Categories identify where a resolved attribute originates so mappings and providers
 * stay explicit. Applications supply all business data; no department, designation,
 * organization, tenant, or group identifiers are predefined by the framework.
 * </p>
 */
public enum AbacAttributeCategory {

	/** Attribute derived from the authenticated user context. */
	USER,

	/** Attribute derived from a validated department mapping. */
	DEPARTMENT,

	/** Attribute derived from a validated designation mapping. */
	DESIGNATION,

	/** Attribute derived from a validated organization mapping. */
	ORGANIZATION,

	/** Attribute derived from the resolved tenant context. */
	TENANT,

	/** Attribute derived from trusted group membership or group context. */
	GROUP,

	/** Attribute derived from the requested resource. */
	RESOURCE,

	/** Attribute derived from trusted ownership resolution. */
	OWNERSHIP,

	/** Attribute derived from trusted request context. */
	REQUEST,

	/** Attribute derived from trusted framework/application environment data. */
	ENVIRONMENT,

	/** Attribute derived from the evaluation clock. */
	TIME,

	/** Application-specific attribute supplied by custom providers. */
	CUSTOM

}
