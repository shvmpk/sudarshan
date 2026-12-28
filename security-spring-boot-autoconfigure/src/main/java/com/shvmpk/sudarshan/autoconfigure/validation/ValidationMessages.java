package com.shvmpk.sudarshan.autoconfigure.validation;

/**
 * Sanitized configuration validation messages.
 *
 * <p>
 * Messages identify property names, valid values, and remediation only. They never
 * interpolate credentials, URLs, tokens, or user-supplied values.
 * </p>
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

	public static final String JWT_ALLOWED_ALGORITHMS_INVALID = "enterprise.security.jwt.allowed-algorithms must list only supported asymmetric JWS algorithms (RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512); none and HMAC algorithms are not permitted";

	public static final String JWT_JWK_SET_URI_INVALID = "enterprise.security.jwt.jwk-set-uri must be an absolute http(s) URL without credentials, query, or fragment when configured";

	public static final String JWT_CLOCK_SKEW_INVALID = "enterprise.security.jwt.clock-skew must be between 0s and 300s";

	public static final String JWT_REQUIRED_CLAIMS_INVALID = "enterprise.security.jwt.required-claims must include sub and exp and contain only non-blank claim names";

	public static final String JWT_ALLOWED_TOKEN_TYPES_INVALID = "enterprise.security.jwt.allowed-token-types must contain only non-blank JOSE typ values";

	public static final String JWT_TOKEN_TYPE_INVALID = "enterprise.security.jwt.token-type must not be blank; access tokens must carry the expected typ claim";

	public static final String JWT_AUDIENCES_INVALID = "enterprise.security.jwt.audiences must contain only non-blank audience values when configured";

	public static final String KEYCLOAK_CLIENT_REGISTRATION_INVALID = "enterprise.security.keycloak.clients entries must each configure non-blank realm, client-id, and issuer-uri, with optional valid http(s) jwk-set-uri and non-blank audiences; clients sharing an issuer must use the same effective jwk-set-uri";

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

	public static final String INVALID_PRESET_VALUE = "Invalid value for enterprise.security.preset; supported values: basic, advanced, enterprise";

	public static final String INVALID_PROVIDER_TYPE_VALUE = "Invalid value for enterprise.security.provider.type; supported values: keycloak";

	public static final String INVALID_MULTITENANCY_STRATEGY_VALUE = "Invalid value for enterprise.security.multitenancy.strategy; supported values: token-claims, subdomain, header, custom";

	public static final String INVALID_MULTITENANCY_ISOLATION_VALUE = "Invalid value for enterprise.security.multitenancy.isolation; supported values: shared-schema, schema-per-tenant, database-per-tenant";

	public static final String INVALID_POLICY_PROVIDER_VALUE = "Invalid value for enterprise.security.policy.provider; supported values: internal, keycloak, opa, custom";

	public static final String INVALID_POLICY_STORAGE_VALUE = "Invalid value for enterprise.security.policy.storage; supported values: jpa, custom";

	public static final String INVALID_CSRF_MODE_VALUE = "Invalid value for enterprise.security.api.csrf-mode; supported values: stateless-bearer, cookie-session";

	public static final String API_PUBLIC_PATHS_INVALID = "enterprise.security.api.public-paths entries must start with /, contain no whitespace, control characters, query, fragment, double slashes, or path traversal, and must not use /* or /**";

	public static final String RBAC_REQUIRES_AUTHORIZATION = "enterprise.security.authorization.rbac.enabled=true requires enterprise.security.authorization.enabled=true";

	public static final String GROUPS_REQUIRES_AUTHORIZATION = "enterprise.security.authorization.groups.enabled=true requires enterprise.security.authorization.enabled=true";

	public static final String PERMISSIONS_REQUIRES_AUTHORIZATION = "enterprise.security.authorization.permissions.enabled=true requires enterprise.security.authorization.enabled=true";

	public static final String ANNOTATIONS_REQUIRES_AUTHORIZATION = "enterprise.security.authorization.annotations.enabled=true requires enterprise.security.authorization.enabled=true";

	public static final String ABAC_REQUIRES_AUTHORIZATION = "enterprise.security.authorization.abac.enabled=true requires enterprise.security.authorization.enabled=true";

	public static final String ANNOTATION_FEATURE_REQUIRED_TEMPLATE = "Authorization annotation {annotation} on {methodOrClass} requires feature {feature} ({backingProperty}=true), enterprise.security.authorization.annotations.enabled=true, and enterprise.security.authorization.enabled=true";

	public static final String MULTITENANCY_CUSTOM_REQUIRES_TENANT_RESOLVER = "enterprise.security.multitenancy.strategy=custom requires a custom TenantResolver bean (com.shvmpk.sudarshan.core.tenant.TenantResolver)";

	public static final String POLICY_PROVIDER_OPA_REQUIRES_INTEGRATION = "enterprise.security.policy.provider=opa requires enterprise.security.policy.enabled=true and enterprise.security.integrations.opa.enabled=true";

	public static final String POLICY_CUSTOM_REQUIRES_ENGINE = "enterprise.security.policy.provider=custom requires a custom PolicyEngine bean (com.shvmpk.sudarshan.core.policy.PolicyEngine)";

	public static final String POLICY_CUSTOM_STORAGE_REQUIRES_STORAGE = "enterprise.security.policy.storage=custom requires a custom PolicyStorage bean (com.shvmpk.sudarshan.core.policy.PolicyStorage)";

	public static final String POLICY_JPA_STORAGE_REQUIRES_DATASOURCE = "enterprise.security.policy.storage=jpa requires a configured datasource (spring.datasource.* with JPA/Flyway)";

	public static final String AUDIT_PERSISTENT_REQUIRES_AUDIT_ENABLED = "enterprise.security.audit.persistent=true requires enterprise.security.audit.enabled=true";

	public static final String AUDIT_PERSISTENT_REQUIRES_STORE = "enterprise.security.audit.persistent=true requires a configured datasource/store (spring.datasource.* with JPA/Flyway or a persistent AuditSink implementation)";

	public static final String AUDIT_ASYNC_REQUIRES_AUDIT_ENABLED = "enterprise.security.audit.async=true requires enterprise.security.audit.enabled=true";

	public static final String FEATURE_MODULE_CLASS_MISSING_TEMPLATE = "{feature} cannot start because {property}=true requires module {module} and class {className}, which are absent from the classpath; add module {module} or disable {property}";

}
