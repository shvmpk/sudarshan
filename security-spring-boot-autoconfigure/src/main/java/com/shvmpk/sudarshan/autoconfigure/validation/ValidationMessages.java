package com.shvmpk.sudarshan.autoconfigure.validation;

/**
 * Sanitized configuration validation messages.
 *
 * <p>Messages identify property names, valid values, and remediation only.
 * They never interpolate credentials, URLs, tokens, or user-supplied values.</p>
 */
public final class ValidationMessages {

	private ValidationMessages() {
	}

	public static final String FRAMEWORK_ENABLED_LOCKED = "enterprise.security.enabled must remain true; the Sudarshan framework cannot be disabled";

	public static final String OAUTH2_ENABLED_LOCKED = "enterprise.security.authentication.oauth2.enabled must remain true; this Basic protection cannot be disabled";

	public static final String OIDC_ENABLED_LOCKED = "enterprise.security.authentication.oidc.enabled must remain true; this Basic protection cannot be disabled";

	public static final String JWT_VALIDATE_ISSUER_LOCKED = "enterprise.security.jwt.validate-issuer must remain true; this Basic protection cannot be disabled";

	public static final String JWT_VALIDATE_AUDIENCE_LOCKED = "enterprise.security.jwt.validate-audience must remain true; this Basic protection cannot be disabled";

	public static final String CORS_ENABLED_LOCKED = "enterprise.security.cors.enabled must remain true; this Basic protection cannot be disabled";

	public static final String KEYCLOAK_SERVER_URL_REQUIRED = "enterprise.security.keycloak.server-url must be configured when the framework is enabled";

	public static final String KEYCLOAK_REALM_REQUIRED = "enterprise.security.keycloak.realm must be configured when the framework is enabled";

	public static final String KEYCLOAK_CLIENT_ID_REQUIRED = "enterprise.security.keycloak.client-id must be configured when the framework is enabled";

	public static final String KEYCLOAK_ISSUER_URI_REQUIRED = "enterprise.security.keycloak.issuer-uri must be configured when the framework is enabled";

	public static final String KEYCLOAK_ADMIN_BASE_URL_REQUIRED = "enterprise.security.keycloak.admin.base-url must not be blank when enterprise.security.identity-management.enabled=true";

	public static final String KEYCLOAK_ADMIN_CLIENT_ID_REQUIRED = "enterprise.security.keycloak.admin.client-id must not be blank when enterprise.security.identity-management.enabled=true";

	public static final String KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED = "enterprise.security.keycloak.admin.client-secret must not be blank when enterprise.security.identity-management.enabled=true";

	public static final String CORS_ORIGINS_INVALID = "enterprise.security.cors.allowed-origins must contain only explicit http(s) origins without wildcards, userinfo, paths, queries, or fragments; wildcard origins are not permitted, including with enterprise.security.cors.allow-credentials=true";

	public static final String POLICY_STORAGE_REQUIRED = "enterprise.security.policy.storage must be configured when enterprise.security.policy.enabled=true; supported values: jpa, custom";

	public static final String MULTITENANCY_STRATEGY_REQUIRED = "enterprise.security.multitenancy.strategy must be configured when enterprise.security.multitenancy.enabled=true; supported values: token-claims, subdomain, header, custom";

	public static final String MULTITENANCY_CLAIM_NAME_REQUIRED = "enterprise.security.multitenancy.claim-name must be configured when enterprise.security.multitenancy.strategy=token-claims";

	public static final String MULTITENANCY_HEADER_NAME_REQUIRED = "enterprise.security.multitenancy.header-name must be configured when enterprise.security.multitenancy.strategy=header";

	public static final String MULTITENANCY_BASE_DOMAIN_REQUIRED = "enterprise.security.multitenancy.base-domain must be configured when enterprise.security.multitenancy.strategy=subdomain";

	public static final String MULTITENANCY_ISOLATION_ENFORCEMENT_LOCKED = "enterprise.security.multitenancy.enforce-isolation must remain true; cross-tenant isolation cannot be disabled";

	public static final String OPA_BASE_URL_REQUIRED = "enterprise.security.integrations.opa.base-url must be configured when enterprise.security.integrations.opa.enabled=true";

	public static final String REDIS_URL_REQUIRED = "enterprise.security.integrations.redis.url must be configured when enterprise.security.integrations.redis.enabled=true";
}
