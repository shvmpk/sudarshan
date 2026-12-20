# Sudarshan Configuration Reference

- **Status:** Finalized.
- **Source of truth:** [`docs/Overview.md`](./Overview.md) (YAML configuration, modular feature activation, presets, and secure defaults).
- **Configuration prefix:** `enterprise.security` (required by the specification; Sudarshan is the framework identity, while `enterprise.security.*` is the YAML namespace).

This reference covers every typed property in `security-spring-boot-autoconfigure`, including secure
defaults, validation groups, preset mappings, feature/module dependencies, and every startup
validation rule with sanitized error messages. The generated
`META-INF/spring-configuration-metadata.json` must match the property table below; an automated
completeness test enforces this contract.

## 1. Binding, Environment, and Secret Rules

- All properties are bound through standard Spring Boot `@ConfigurationProperties` binding. Use
  kebab-case in YAML (for example `server-url`, `allowed-origins`, `enforce-isolation`); Spring Boot
  relaxed binding also accepts camelCase and environment-style names.
- The canonical environment variable form replaces dots with underscores, removes hyphens, and
  uppercases the result. Examples: `enterprise.security.preset` →
  `ENTERPRISE_SECURITY_PRESET`; `enterprise.security.keycloak.server-url` →
  `ENTERPRISE_SECURITY_KEYCLOAK_SERVERURL`; `enterprise.security.multitenancy.enforce-isolation` →
  `ENTERPRISE_SECURITY_MULTITENANCY_ENFORCEISOLATION`.
- Property values may use standard Spring placeholders, for example
  `server-url: ${KEYCLOAK_URL}`, `realm: ${KEYCLOAK_REALM}`, and
  `client-secret: ${KEYCLOAK_ADMIN_CLIENT_SECRET}`. Placeholder values resolve from the Spring
  `Environment`, including OS environment variables, system properties, mounted secret files
  imported with `spring.config.import`, or property sources supplied by an external secret manager
  or config server.
- No credentials, client secrets, realms, client identifiers, roles, permissions, tenant
  identifiers, or identity-provider URLs have hardcoded defaults. Required values are supplied by
  configuration, environment, or placeholders.
- Passwords and client secrets are never included in `toString()` output, logs, metrics labels, or
  sanitized validation messages. Service URLs, configured objects, and allowed-origin lists are
  summarized as configured/unconfigured counts or booleans in `toString()`.
- Validation messages never echo rejected values such as invalid origins or blank credentials.
- Preset precedence is **explicit property > preset default > framework default**. Presets only
  supply feature-flag defaults; they contain no runtime logic and never override explicit YAML,
  profile, environment, or command-line properties. The default preset is `basic`. Preset defaults
  are resolved by a Spring Boot `EnvironmentPostProcessor` before conditional bean evaluation.
- Basic-tier protections are locked on and cannot be configured off:
  `enterprise.security.enabled`, `authentication.oauth2.enabled`, `authentication.oidc.enabled`,
  `jwt.validate-issuer`, `jwt.validate-audience`, and `cors.enabled`.

## 2. Complete Property Reference

All 59 properties are typed. `none` means no default is supplied and the property is either optional
or required by the validation group shown. Feature-required fields are validated only with their
feature's group (when that feature is enabled); a disabled feature never requires inactive fields.

### 2.1 Root, Provider, Keycloak, and JWT

| Property | Type | Default | Validation / required | Description |
| --- | --- | --- | --- | --- |
| `enterprise.security.enabled` | `boolean` | `true` | Basic group: must remain `true` | Enables the framework. Locked Basic protection. |
| `enterprise.security.preset` | `Preset` (`basic`, `advanced`, `enterprise`) | `basic` | Unknown values fail binding | Preset supplying defaults for feature flags only. |
| `enterprise.security.provider.type` | `ProviderType` (`keycloak`) | `keycloak` | Keycloak is the only supported value | Centralized identity provider. |
| `enterprise.security.keycloak.server-url` | `String` | `none` | Basic group: non-blank | Keycloak server base URL for discovery and supported REST calls. |
| `enterprise.security.keycloak.realm` | `String` | `none` | Basic group: non-blank | Keycloak realm issuing tokens for the application. |
| `enterprise.security.keycloak.client-id` | `String` | `none` | Basic group: non-blank | OAuth2/OIDC client identifier accepted by this resource server. |
| `enterprise.security.keycloak.issuer-uri` | `String` | `none` | Basic group: non-blank | Expected token issuer URI used for validation/discovery. |
| `enterprise.security.keycloak.clients` | `List<Client>` | empty list | R20: every entry requires non-blank `realm`, `client-id`, and valid absolute `http(s)` `issuer-uri`; optional `jwk-set-uri` and `audiences` must be valid; entries sharing an issuer use the same effective JWK Set URI | Additional realm/client registrations for multi-realm or multi-client token validation. Entry keys: `realm`, `client-id`, `issuer-uri`, optional `jwk-set-uri`, `audiences`. |
| `enterprise.security.keycloak.admin.base-url` | `String` | `none` | IdentityManagement group: non-blank | Keycloak Admin REST base URL; required only when identity management is enabled. |
| `enterprise.security.keycloak.admin.client-id` | `String` | `none` | IdentityManagement group: non-blank | Keycloak Admin REST client identifier; required only when identity management is enabled. |
| `enterprise.security.keycloak.admin.client-secret` | `String` | `none` | IdentityManagement group: non-blank; secret | Keycloak Admin REST client secret; redacted from logs and `toString()`. |
| `enterprise.security.jwt.validate-issuer` | `boolean` | `true` | Basic group: must remain `true` | Validates token issuer. Locked Basic protection. |
| `enterprise.security.jwt.validate-audience` | `boolean` | `true` | Basic group: must remain `true` | Validates token audience/client. Locked Basic protection. |
| `enterprise.security.jwt.allowed-algorithms` | `List<String>` | `["RS256"]` | Basic group: non-empty; asymmetric JWS names only (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`); `none` and HMAC rejected | Allowed JWS signature algorithm names enforced by the decoder. |
| `enterprise.security.jwt.jwk-set-uri` | `String` | `none` | Basic group: optional absolute `http(s)` URL without userinfo, query, or fragment | Explicit JWK Set URI; when omitted, the decoder resolves `jwks_uri` from OIDC discovery at `keycloak.issuer-uri`. |
| `enterprise.security.jwt.clock-skew` | `Duration` | `30s` | Basic group: `0s` to `300s` inclusive | Maximum accepted clock skew for `exp`, `nbf`, and `iat` validation. |
| `enterprise.security.jwt.required-claims` | `List<String>` | `["sub", "exp"]` | Basic group: non-empty, non-blank, must include `sub` and `exp` | Claims that must be present and non-empty in every access token. |
| `enterprise.security.jwt.allowed-token-types` | `List<String>` | `["JWT", "at+jwt"]` | Basic group: non-empty, non-blank values only | Allowed JOSE header `typ` values; missing or other header types are rejected. |
| `enterprise.security.jwt.token-type` | `String` | `Bearer` | Basic group: non-blank | Expected payload `typ` claim; access tokens carry `Bearer`, so ID tokens are rejected. |
| `enterprise.security.jwt.audiences` | `List<String>` | empty list | Basic group: configured values must be non-blank | Accepted token audiences; when empty, the configured Keycloak `client-id` for that issuer is required. |

### 2.2 Authentication and CORS

| Property | Type | Default | Validation / required | Description |
| --- | --- | --- | --- | --- |
| `enterprise.security.authentication.oauth2.enabled` | `boolean` | `true` | Basic group: must remain `true` | OAuth2 bearer-token resource-server processing. Locked Basic protection. |
| `enterprise.security.authentication.oidc.enabled` | `boolean` | `true` | Basic group: must remain `true` | OIDC discovery/claim handling for validated tokens. Locked Basic protection. |
| `enterprise.security.authentication.sso.enabled` | `boolean` | `false` | Optional feature flag | Enables SSO/single-logout integration managed through Keycloak. |
| `enterprise.security.authentication.federation.enabled` | `boolean` | `false` | Optional feature flag | Enables identity-federation integration managed through Keycloak. |
| `enterprise.security.cors.enabled` | `boolean` | `true` | Basic group: must remain `true` | Enables secure CORS processing. Locked Basic protection. |
| `enterprise.security.cors.allowed-origins` | `List<String>` | empty list (deny all origins) | Basic group: explicit `http(s)` origins only; no wildcards | Allowed cross-origin origins (scheme, host, optional port). |
| `enterprise.security.cors.allow-credentials` | `boolean` | `false` | Never permitted with wildcard origins | Allows credentialed requests only for explicit configured origins. |
| `enterprise.security.api.public-paths` | `List<String>` | empty list (deny all endpoints) | R22: each entry must start with `/`, avoid traversal/query/fragment/double-slash/whitespace/control characters, and reject `/*` or `/**` | Explicit path patterns permitted without authentication; every other path requires authentication. |
| `enterprise.security.api.csrf-mode` | `CsrfProtectionMode` (`stateless-bearer`, `cookie-session`) | `stateless-bearer` | Unknown values fail binding; no disabled mode | CSRF protection mode matching how credentials travel (`stateless-bearer` or `cookie-session`). |
| `enterprise.security.openapi.enabled` | `boolean` | `false` | Disabled by default; enabled endpoints remain authenticated unless explicitly permitted | Enables OpenAPI/Swagger endpoints and activates internal-path/secret-property schema sanitization when SpringDoc is present. |

### 2.3 Authorization, Identity, Audit, Observability, and MFA

| Property | Type | Default | Validation / required | Description |
| --- | --- | --- | --- | --- |
| `enterprise.security.authorization.enabled` | `boolean` | `false` | Parent switch for authorization sub-features | Master switch for the authorization subsystem. |
| `enterprise.security.authorization.rbac.enabled` | `boolean` | `false` | Requires `authorization.enabled=true` | RBAC evaluation and role hierarchy support. |
| `enterprise.security.authorization.groups.enabled` | `boolean` | `false` | Requires `authorization.enabled=true` | Group membership and group-based authorization. |
| `enterprise.security.authorization.permissions.enabled` | `boolean` | `false` | Requires `authorization.enabled=true` | Application-defined permissions and role/group mappings. |
| `enterprise.security.authorization.annotations.enabled` | `boolean` | `false` | Requires `authorization.enabled=true` | Custom authorization annotations and method security. |
| `enterprise.security.authorization.abac.enabled` | `boolean` | `false` | Requires `authorization.enabled=true` | ABAC attribute providers and evaluation. |
| `enterprise.security.identity-management.enabled` | `boolean` | `false` | Requires Keycloak Admin settings when enabled | Keycloak-backed user, role, and group administration. |
| `enterprise.security.audit.enabled` | `boolean` | `false` | Optional feature flag | Centralized security audit event handling. |
| `enterprise.security.audit.persistent` | `boolean` | `false` | Requires `audit.enabled=true` and datasource/store | Persistent audit storage (JPA/PostgreSQL and Flyway when enabled). |
| `enterprise.security.audit.async` | `boolean` | `false` | Requires `audit.enabled=true` | Bounded asynchronous audit processing. |
| `enterprise.security.observability.metrics.enabled` | `boolean` | `false` | Optional feature flag | Micrometer meters/health integration for enabled features. |
| `enterprise.security.observability.tracing.enabled` | `boolean` | `false` | Optional feature flag | Micrometer Tracing integration for enabled features. |
| `enterprise.security.mfa.enabled` | `boolean` | `false` | Optional feature flag | MFA enforcement/step-up inspection using Keycloak-issued claims. |

### 2.4 Policy, Multi-Tenancy, and Optional Integrations

| Property | Type | Default | Validation / required | Description |
| --- | --- | --- | --- | --- |
| `enterprise.security.policy.enabled` | `boolean` | `false` | Optional feature flag | Enables dynamic policy management. |
| `enterprise.security.policy.provider` | `PolicyProvider` (`internal`, `keycloak`, `opa`, `custom`) | `internal` | `opa` requires OPA integration; `custom` requires bean | Policy evaluation provider. |
| `enterprise.security.policy.storage` | `PolicyStorageType` (`jpa`, `custom`) | `none` | Policy group: required when policy is enabled | Policy storage provider; no unsafe implicit default. |
| `enterprise.security.multitenancy.enabled` | `boolean` | `false` | Optional feature flag | Enables multi-tenancy. |
| `enterprise.security.multitenancy.strategy` | `Strategy` (`token-claims`, `subdomain`, `header`, `custom`) | `none` | Multitenancy group: required when multi-tenancy is enabled | Tenant resolution strategy. |
| `enterprise.security.multitenancy.isolation` | `TenantIsolationMode` (`shared-schema`, `schema-per-tenant`, `database-per-tenant`) | `shared-schema` | Mandatory tenant discriminator enforced for shared schema | Tenant data isolation strategy. |
| `enterprise.security.multitenancy.enforce-isolation` | `boolean` | `true` | Basic group: must remain `true` | Mandatory cross-tenant isolation enforcement. |
| `enterprise.security.multitenancy.claim-name` | `String` | `none` | MultitenancyTokenClaims group: non-blank | JWT claim name for `token-claims` resolution. |
| `enterprise.security.multitenancy.header-name` | `String` | `none` | MultitenancyHeader group: non-blank | Request header name for `header` resolution; validated against identity. |
| `enterprise.security.multitenancy.base-domain` | `String` | `none` | MultitenancySubdomain group: non-blank | Base domain for `subdomain` resolution. |
| `enterprise.security.integrations.opa.enabled` | `boolean` | `false` | Optional feature flag | Enables optional OPA integration over Spring REST (no OPA Java client). |
| `enterprise.security.integrations.opa.base-url` | `String` | `none` | OpaIntegration group: non-blank | OPA base URL; required only when OPA integration is enabled. |
| `enterprise.security.integrations.redis.enabled` | `boolean` | `false` | Optional feature flag | Enables optional Redis-backed integration. |
| `enterprise.security.integrations.redis.url` | `String` | `none` | RedisIntegration group: non-blank | Redis connection URL (`redis://` or `rediss://`); required only when Redis integration is enabled. |
| `enterprise.security.integrations.redis.username` | `String` | `none` | Optional | Redis username; typically supplied through a placeholder. |
| `enterprise.security.integrations.redis.password` | `String` | `none` | Optional; secret | Redis password; redacted from logs and `toString()`. |

## 3. Enumerated Values

| Property | Accepted YAML values | Binding behavior |
| --- | --- | --- |
| `enterprise.security.preset` | `basic`, `advanced`, `enterprise` | Unknown value fails startup listing `basic, advanced, enterprise`. |
| `enterprise.security.provider.type` | `keycloak` | Unknown value fails startup listing `keycloak`. |
| `enterprise.security.policy.provider` | `internal`, `keycloak`, `opa`, `custom` | Unknown value fails startup listing `internal, keycloak, opa, custom`. |
| `enterprise.security.policy.storage` | `jpa`, `custom` | Unknown value fails startup listing `jpa, custom`; missing value fails when policy is enabled. |
| `enterprise.security.multitenancy.strategy` | `token-claims`, `subdomain`, `header`, `custom` | Unknown value fails startup listing `token-claims, subdomain, header, custom`; missing value fails when multi-tenancy is enabled. |
| `enterprise.security.multitenancy.isolation` | `shared-schema`, `schema-per-tenant`, `database-per-tenant` | Unknown value fails startup listing `shared-schema, schema-per-tenant, database-per-tenant`. |
| `enterprise.security.api.csrf-mode` | `stateless-bearer`, `cookie-session` | Unknown value fails startup listing `stateless-bearer, cookie-session`. |

## 4. Preset Feature-Flag Matrix

Presets set only the boolean/or enum feature defaults below. Non-flag settings (Keycloak URLs and
realm, tenant resolver strategy settings, policy storage, datasource/store, admin credentials, OPA
URL, Redis URL) are never defaulted by a preset and must be supplied when the enabled feature
requires them. Explicit properties always override preset defaults in both directions.

| Feature property | Basic | Advanced | Enterprise |
| --- | --- | --- | --- |
| `enterprise.security.enabled` | `true` (locked) | `true` (locked) | `true` (locked) |
| `enterprise.security.provider.type` | `keycloak` | `keycloak` | `keycloak` |
| `enterprise.security.authentication.oauth2.enabled` | `true` (locked) | `true` | `true` |
| `enterprise.security.authentication.oidc.enabled` | `true` (locked) | `true` | `true` |
| `enterprise.security.jwt.validate-issuer` | `true` (locked) | `true` | `true` |
| `enterprise.security.jwt.validate-audience` | `true` (locked) | `true` | `true` |
| `enterprise.security.cors.enabled` | `true` (locked) | `true` | `true` |
| `enterprise.security.authorization.enabled` | `false` | `true` | `true` |
| `enterprise.security.authorization.rbac.enabled` | `false` | `true` | `true` |
| `enterprise.security.authorization.groups.enabled` | `false` | `true` | `true` |
| `enterprise.security.authorization.permissions.enabled` | `false` | `true` | `true` |
| `enterprise.security.authorization.annotations.enabled` | `false` | `true` | `true` |
| `enterprise.security.authorization.abac.enabled` | `false` | `false` | `true` |
| `enterprise.security.identity-management.enabled` | `false` | `true` | `true` |
| `enterprise.security.audit.enabled` | `false` | `true` | `true` |
| `enterprise.security.audit.persistent` | `false` | `true` | `true` |
| `enterprise.security.audit.async` | `false` | `true` | `true` |
| `enterprise.security.observability.metrics.enabled` | `false` | `true` | `true` |
| `enterprise.security.observability.tracing.enabled` | `false` | `false` | `true` |
| `enterprise.security.mfa.enabled` | `false` | `false` | `true` |
| `enterprise.security.authentication.sso.enabled` | `false` | `false` | `true` |
| `enterprise.security.authentication.federation.enabled` | `false` | `false` | `true` |
| `enterprise.security.policy.enabled` | `false` | `false` | `true` |
| `enterprise.security.multitenancy.enabled` | `false` | `false` | `true` |
| `enterprise.security.integrations.opa.enabled` | `false` | `false` | `true` |
| `enterprise.security.integrations.redis.enabled` | `false` | `false` | `true` |

Preset examples:

- `preset: enterprise` with `multitenancy.enabled: false` → Enterprise defaults with multi-tenancy
  explicitly disabled; all other Enterprise flags still apply.
- `preset: advanced` with `authorization.abac.enabled: true` → Advanced defaults plus ABAC (and any
  ABAC-required settings).
- `preset: enterprise` with `audit.enabled: false` leaves preset defaults `audit.persistent=true`
  and `audit.async=true`; startup fails until both dependent flags are explicitly disabled.
- `preset: basic` with `authorization.enabled: true` and
  `authorization.rbac.enabled: true` enables authorization/RBAC only; groups, permissions,
  annotations, and ABAC stay off unless explicitly enabled.

## 5. Feature and Module Dependencies

Each configurable feature has its own typed `@ConfigurationProperties` class and its own `enabled`
property (or, for audit, its own `enabled`/`persistent`/`async` flags). An enabled feature whose
owning module or required library is absent from the classpath must fail fast before missing classes
are loaded; a disabled feature must start cleanly without the module.

| Feature | Enabling property | Owning module(s) / dependency | Optional libraries or beans |
| --- | --- | --- | --- |
| Framework, Basic auth, JWT, CORS | `enterprise.security.enabled` and locked Basic flags | `security-core`, `security-authentication`, `security-keycloak`, `security-exceptions`, `security-spring-boot-autoconfigure` | None beyond Spring Security resource-server/validation support |
| RBAC, groups, permissions, annotations | `enterprise.security.authorization.*` | `security-authorization` | Spring Security method/authorization support |
| ABAC | `enterprise.security.authorization.abac.enabled` | `security-abac` | Custom attribute providers/evaluators in `security-core` |
| Identity management | `enterprise.security.identity-management.enabled` | `security-keycloak` | Keycloak Admin REST via Spring REST support; no production Admin Client library |
| Audit logging/persistence | `enterprise.security.audit.enabled`, `audit.persistent` | `security-audit` | JPA/Flyway/PostgreSQL optional in the owning module when persistence is enabled; datasource required |
| Policy management | `enterprise.security.policy.enabled`, `policy.provider`, `policy.storage` | `security-policy` | JPA/Flyway for `jpa` storage; custom `PolicyStorage`/`PolicyEngine` beans for `custom`; OPA/Redis adapters optional |
| Multi-tenancy | `enterprise.security.multitenancy.enabled` | `security-multitenancy` | JPA/Flyway/data-source routing optional when persistence adapters are used; `TenantResolver` bean for `custom` |
| MFA and step-up | `enterprise.security.mfa.enabled` | `security-keycloak`, `security-authentication` | Keycloak-managed methods; no custom MFA cryptography |
| SSO and federation | `enterprise.security.authentication.sso.enabled`, `authentication.federation.enabled` | `security-keycloak`, `security-authentication` | Keycloak-brokered OIDC/SAML/LDAP/AD integrations |
| Metrics | `enterprise.security.observability.metrics.enabled` | Feature modules via `security-core` observability hooks, `security-spring-boot-autoconfigure` | Micrometer registry (for example Prometheus) optional and conditional |
| Distributed tracing | `enterprise.security.observability.tracing.enabled` | Feature modules via `security-core` observability hooks, `security-spring-boot-autoconfigure` | Micrometer Tracing/OpenTelemetry starter optional and conditional |
| OPA integration | `enterprise.security.integrations.opa.enabled` | `security-policy` adapter, `security-spring-boot-autoconfigure` | Spring REST support only; no OPA Java client |
| Redis integration | `enterprise.security.integrations.redis.enabled` | `security-policy` optional cache adapter, `security-spring-boot-autoconfigure` | Optional Redis/Lettuce via Spring Data Redis starter |

### 5.1 Basic-only dependency graph

The default `security-spring-boot-starter` brings every functional module transitively so an
application can enable an optional feature later through YAML alone. The optional modules
`security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, and
`security-audit` are still removable with standard Maven exclusions. When they are excluded (or
otherwise absent while their features stay disabled), the Basic runtime consists of only:

| Module | Basic responsibility |
| --- | --- |
| `security-spring-boot-starter` | Single consumer dependency |
| `security-core` | Shared immutable models, contexts, error codes, and extension SPIs |
| `security-authentication` | Resource-server JWT validation, OAuth2/OIDC support, and security headers/CORS/CSRF helpers |
| `security-keycloak` | Keycloak claim converters, OIDC discovery/client factory, and Keycloak integration helpers |
| `security-exceptions` | Correlation IDs, safe error contract, MVC advice, rate-limit filter, and Spring Security responders |
| `security-spring-boot-autoconfigure` | Typed properties, preset defaults, startup validation, and conditional Basic auto-configuration |

```text
security-spring-boot-starter
├── security-core
├── security-authentication
│   └── security-core
├── security-keycloak
│   ├── security-core
│   └── security-authentication
├── security-exceptions
│   └── security-core
└── security-spring-boot-autoconfigure
    ├── security-core
    ├── security-authentication
    ├── security-keycloak
    └── security-exceptions
```

Basic transitive third-party support is limited to Spring Boot web, OAuth2 resource-server,
validation, and auto-configuration support, Jackson, Spring Security web, SLF4J, Jakarta
Validation, and the Servlet API (provided). No JPA/Hibernate ORM, Flyway, PostgreSQL driver,
Redis client, OPA client, Micrometer, or SpringDoc dependency is required in the Basic-only tree;
those libraries remain optional in the owning modules and are activated only by their features.

A consumer that wants the slimmed Basic-only graph uses standard Maven exclusion:

```xml
<dependency>
  <groupId>com.shvmpk.sudarshan</groupId>
  <artifactId>security-spring-boot-starter</artifactId>
  <exclusions>
    <exclusion>
      <groupId>com.shvmpk.sudarshan</groupId>
      <artifactId>security-authorization</artifactId>
    </exclusion>
    <exclusion>
      <groupId>com.shvmpk.sudarshan</groupId>
      <artifactId>security-abac</artifactId>
    </exclusion>
    <exclusion>
      <groupId>com.shvmpk.sudarshan</groupId>
      <artifactId>security-policy</artifactId>
    </exclusion>
    <exclusion>
      <groupId>com.shvmpk.sudarshan</groupId>
      <artifactId>security-multitenancy</artifactId>
    </exclusion>
    <exclusion>
      <groupId>com.shvmpk.sudarshan</groupId>
      <artifactId>security-audit</artifactId>
    </exclusion>
  </exclusions>
</dependency>
```

With that classpath, Basic starts with no datasource, JPA, Redis, OPA, or optional-module beans;
disabled optional features register no classes or beans, while an enabled feature whose owning
module is absent fails startup with the documented sanitized message.

## 6. Startup Validation Matrix

Every rule below is the required startup validation contract with a sanitized message that identifies
the relevant property names and remediation; no message includes secret values, tokens, or
user-supplied values. Property-level constraints and their validation groups are implemented in the
typed configuration model. Cross-property combinations, preset override resolution, and missing
module/bean checks are enforced before conditional beans are created.

| ID | Invalid or unsafe condition | Property names | Sanitized error message / expected result |
| --- | --- | --- | --- |
| R1 | `enterprise.security.enabled=false`, or a locked Basic protection disabled | `enterprise.security.enabled`, `authentication.oauth2.enabled`, `authentication.oidc.enabled`, `jwt.validate-issuer`, `jwt.validate-audience`, `cors.enabled` | `enterprise.security.enabled must remain true; the Sudarshan framework cannot be disabled`; `enterprise.security.authentication.oauth2.enabled must remain true; this Basic protection cannot be disabled`; `enterprise.security.authentication.oidc.enabled must remain true; this Basic protection cannot be disabled`; `enterprise.security.jwt.validate-issuer must remain true; this Basic protection cannot be disabled`; `enterprise.security.jwt.validate-audience must remain true; this Basic protection cannot be disabled`; `enterprise.security.cors.enabled must remain true; this Basic protection cannot be disabled` |
| R2 | Unknown preset, provider, strategy, isolation, policy provider, or policy storage value | `enterprise.security.preset`, `provider.type`, `multitenancy.strategy`, `multitenancy.isolation`, `policy.provider`, `policy.storage` | `Invalid value for enterprise.security.preset; supported values: basic, advanced, enterprise`; `Invalid value for enterprise.security.provider.type; supported values: keycloak`; `Invalid value for enterprise.security.multitenancy.strategy; supported values: token-claims, subdomain, header, custom`; `Invalid value for enterprise.security.multitenancy.isolation; supported values: shared-schema, schema-per-tenant, database-per-tenant`; `Invalid value for enterprise.security.policy.provider; supported values: internal, keycloak, opa, custom`; `Invalid value for enterprise.security.policy.storage; supported values: jpa, custom` |
| R3 | RBAC, groups, permissions, or annotations enabled while authorization is disabled | `enterprise.security.authorization.enabled`, `enterprise.security.authorization.rbac.enabled`, `...groups.enabled`, `...permissions.enabled`, `...annotations.enabled` | `enterprise.security.authorization.rbac.enabled=true requires enterprise.security.authorization.enabled=true`; `enterprise.security.authorization.groups.enabled=true requires enterprise.security.authorization.enabled=true`; `enterprise.security.authorization.permissions.enabled=true requires enterprise.security.authorization.enabled=true`; `enterprise.security.authorization.annotations.enabled=true requires enterprise.security.authorization.enabled=true` |
| R4 | ABAC enabled while authorization is disabled | `enterprise.security.authorization.enabled`, `enterprise.security.authorization.abac.enabled` | `enterprise.security.authorization.abac.enabled=true requires enterprise.security.authorization.enabled=true` |
| R5 | Any framework authorization annotation used while annotations or its backing feature is disabled | `enterprise.security.authorization.enabled`, `enterprise.security.authorization.annotations.enabled`, `enterprise.security.authorization.permissions.enabled`, `...groups.enabled`, `...rbac.enabled`, `...abac.enabled` | `Authorization annotation {annotation} on {methodOrClass} requires feature {feature} ({backingProperty}=true), enterprise.security.authorization.annotations.enabled=true, and enterprise.security.authorization.enabled=true` (`@RequirePermission` → permissions, `@RequireGroup` → groups, `@RequireAnyRole` → rbac, `@RequireOwnership` → abac) |
| R6 | Multi-tenancy enabled without a resolvable strategy or its required settings | `enterprise.security.multitenancy.enabled`, `enterprise.security.multitenancy.strategy`, `multitenancy.claim-name`, `multitenancy.header-name`, `multitenancy.base-domain` | `enterprise.security.multitenancy.strategy must be configured when enterprise.security.multitenancy.enabled=true; supported values: token-claims, subdomain, header, custom`; `enterprise.security.multitenancy.claim-name must be configured when enterprise.security.multitenancy.strategy=token-claims`; `enterprise.security.multitenancy.header-name must be configured when enterprise.security.multitenancy.strategy=header`; `enterprise.security.multitenancy.base-domain must be configured when enterprise.security.multitenancy.strategy=subdomain`; `enterprise.security.multitenancy.strategy=custom requires a custom TenantResolver bean (com.shvmpk.sudarshan.core.tenant.TenantResolver)` |
| R7 | Isolation enforcement attempted to be disabled | `enterprise.security.multitenancy.enforce-isolation` | `enterprise.security.multitenancy.enforce-isolation must remain true; cross-tenant isolation cannot be disabled` |
| R8 | Policy management enabled without a storage provider | `enterprise.security.policy.enabled`, `enterprise.security.policy.storage` | `enterprise.security.policy.storage must be configured when enterprise.security.policy.enabled=true; supported values: jpa, custom` |
| R9 | `policy.provider=opa` without OPA integration enabled | `enterprise.security.policy.enabled`, `enterprise.security.policy.provider`, `enterprise.security.integrations.opa.enabled` | `enterprise.security.policy.provider=opa requires enterprise.security.policy.enabled=true and enterprise.security.integrations.opa.enabled=true` |
| R10 | `policy.provider=custom` without a custom engine bean, custom policy storage without a storage bean, or `jpa` policy storage without a datasource | `enterprise.security.policy.enabled`, `enterprise.security.policy.provider`, `enterprise.security.policy.storage` | `enterprise.security.policy.provider=custom requires a custom PolicyEngine bean (com.shvmpk.sudarshan.core.policy.PolicyEngine)`; `enterprise.security.policy.storage=custom requires a custom PolicyStorage bean (com.shvmpk.sudarshan.core.policy.PolicyStorage)`; `enterprise.security.policy.storage=jpa requires a configured datasource (spring.datasource.* with JPA/Flyway)` |
| R11 | Persistent audit enabled while audit is disabled or without a datasource/store; async audit while audit is disabled | `enterprise.security.audit.enabled`, `enterprise.security.audit.persistent`, `enterprise.security.audit.async`, `spring.datasource.*` | `enterprise.security.audit.persistent=true requires enterprise.security.audit.enabled=true`; `enterprise.security.audit.persistent=true requires a configured datasource/store (spring.datasource.* with JPA/Flyway or a persistent AuditSink implementation)`; `enterprise.security.audit.async=true requires enterprise.security.audit.enabled=true` |
| R12 | Identity management enabled without Keycloak admin base URL/client credentials | `enterprise.security.identity-management.enabled`, `enterprise.security.keycloak.admin.base-url`, `enterprise.security.keycloak.admin.client-id`, `enterprise.security.keycloak.admin.client-secret` | `enterprise.security.keycloak.admin.base-url must not be blank when enterprise.security.identity-management.enabled=true`; `enterprise.security.keycloak.admin.client-id must not be blank when enterprise.security.identity-management.enabled=true`; `enterprise.security.keycloak.admin.client-secret must not be blank when enterprise.security.identity-management.enabled=true` (secret values never appear in messages) |
| R13 | Redis integration enabled without connection settings | `enterprise.security.integrations.redis.enabled`, `enterprise.security.integrations.redis.url`, `enterprise.security.integrations.redis.username`, `enterprise.security.integrations.redis.password` | `enterprise.security.integrations.redis.url must be configured when enterprise.security.integrations.redis.enabled=true` |
| R14 | Any enabled feature whose module or required library is absent from the classpath | `enterprise.security.authorization.*`, `authorization.abac.enabled`, `identity-management.enabled`, `audit.enabled`, `audit.persistent`, `policy.enabled`, `multitenancy.enabled`, `mfa.enabled`, `authentication.sso.enabled`, `authentication.federation.enabled`, `observability.metrics.enabled`, `observability.tracing.enabled`, `integrations.opa.enabled`, `integrations.redis.enabled` | `{feature} cannot start because {property}=true requires module {module} and class {className}, which are absent from the classpath; add module {module} or disable {property}`; checked by class name before loading so no `NoClassDefFoundError` leaks |
| R15 | CORS wildcard origin combined with credentials, or any permissive/insecure origin requested | `enterprise.security.cors.allowed-origins`, `enterprise.security.cors.allow-credentials` | `enterprise.security.cors.allowed-origins must contain only explicit http(s) origins without wildcards, userinfo, paths, queries, or fragments; wildcard origins are not permitted, including with enterprise.security.cors.allow-credentials=true` |
| R16 | Missing or invalid configuration for a disabled feature | `identity-management.enabled`, `keycloak.admin.*`, `policy.enabled`, `policy.storage`, `multitenancy.enabled`, `multitenancy.strategy`, `integrations.opa.enabled`, `integrations.opa.base-url`, `integrations.redis.enabled`, `integrations.redis.url` | No error: feature validation groups are not executed for disabled features. For example, `identity-management.enabled=false` does not require `keycloak.admin.*`, `policy.enabled=false` does not require `policy.storage`, and `multitenancy.enabled=false` does not require `multitenancy.strategy`. |
| R17 | Valid combinations with optional features explicitly disabled | Disabled feature properties, including `multitenancy.enabled`, `policy.enabled`, `audit.enabled`, `integrations.opa.enabled`, `integrations.redis.enabled` | Startup succeeds; disabled features register no beans, filters, controllers, repositories, scheduled jobs, listeners, health indicators, meters, tracing bridges, migrations, or external connections. |
| R18 | Required Keycloak connection settings missing or blank | `enterprise.security.keycloak.server-url`, `enterprise.security.keycloak.realm`, `enterprise.security.keycloak.client-id`, `enterprise.security.keycloak.issuer-uri` | `enterprise.security.keycloak.server-url must be configured when the framework is enabled`; `enterprise.security.keycloak.realm must be configured when the framework is enabled`; `enterprise.security.keycloak.client-id must be configured when the framework is enabled`; `enterprise.security.keycloak.issuer-uri must be configured when the framework is enabled` |
| R19 | OPA integration enabled without OPA base URL | `enterprise.security.integrations.opa.enabled`, `enterprise.security.integrations.opa.base-url` | `enterprise.security.integrations.opa.base-url must be configured when enterprise.security.integrations.opa.enabled=true` |
| R20 | Additional Keycloak realm/client registration invalid (blank `realm`, `client-id`, or `issuer-uri`; unsafe `jwk-set-uri`; blank audience; contradictory JWK Set URI for the same issuer) | `enterprise.security.keycloak.clients`, `enterprise.security.keycloak.clients[].realm`, `...client-id`, `...issuer-uri`, `...jwk-set-uri`, `...audiences`, `enterprise.security.jwt.jwk-set-uri` | `enterprise.security.keycloak.clients entries must each configure non-blank realm, client-id, and issuer-uri, with optional valid http(s) jwk-set-uri and non-blank audiences; clients sharing an issuer must use the same effective jwk-set-uri` |
| R21 | Invalid JWT validation policy values (unsafe algorithm allowlist, unsafe JWK Set URI, out-of-range clock skew, missing `sub`/`exp` required claim, blank token type/audience) | `enterprise.security.jwt.allowed-algorithms`, `jwt.jwk-set-uri`, `jwt.clock-skew`, `jwt.required-claims`, `jwt.allowed-token-types`, `jwt.token-type`, `jwt.audiences` | `enterprise.security.jwt.allowed-algorithms must list only supported asymmetric JWS algorithms (RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512); none and HMAC algorithms are not permitted`; `enterprise.security.jwt.jwk-set-uri must be an absolute http(s) URL without credentials, query, or fragment when configured`; `enterprise.security.jwt.clock-skew must be between 0s and 300s`; `enterprise.security.jwt.required-claims must include sub and exp and contain only non-blank claim names`; `enterprise.security.jwt.allowed-token-types must contain only non-blank JOSE typ values`; `enterprise.security.jwt.token-type must not be blank; access tokens must carry the expected typ claim`; `enterprise.security.jwt.audiences must contain only non-blank audience values when configured` |
| R22 | Invalid public path pattern or CSRF protection mode value | `enterprise.security.api.public-paths`, `enterprise.security.api.csrf-mode` | `enterprise.security.api.public-paths entries must start with /, contain no whitespace, control characters, query, fragment, double slashes, or path traversal, and must not use /* or /**`; `Invalid value for enterprise.security.api.csrf-mode; supported values: stateless-bearer, cookie-session` |

Additional startup failure binding rules:

- Locked Basic protections remain active in every preset and every valid feature combination;
  disabling or weakening one fails startup rather than silently continuing.
- Any enabled feature that also requires a storage/datasource bean (persistent audit, `jpa`
  policy storage, or custom policy storage) fails closed when the datasource or store is absent;
  no tables or migrations are created for disabled features.
- Missing-module checks resolve documented marker class names before loading optional classes, so
  absent modules fail with an actionable message instead of a `NoClassDefFoundError`. Each
  optional module publishes its documented marker class when it is implemented; the owning module,
  marker class name, enabling property, and remediation appear in the message.

## 7. Example Configurations

The constructor and binding behavior are identical for all presets; only YAML/profiles change.
Values shown are placeholders, never committed secrets.

```yaml
enterprise:
  security:
    enabled: true
    preset: basic
    provider:
      type: keycloak
    keycloak:
      server-url: ${KEYCLOAK_URL}
      realm: ${KEYCLOAK_REALM}
      client-id: ${KEYCLOAK_CLIENT_ID}
      issuer-uri: ${KEYCLOAK_ISSUER_URI}
    jwt:
      validate-issuer: true
      validate-audience: true
      allowed-algorithms:
        - RS256
      clock-skew: 30s
    cors:
      allowed-origins:
        - https://app.example.com
      allow-credentials: false
```

```yaml
enterprise:
  security:
    preset: advanced
    keycloak:
      admin:
        base-url: ${KEYCLOAK_ADMIN_BASE_URL}
        client-id: ${KEYCLOAK_ADMIN_CLIENT_ID}
        client-secret: ${KEYCLOAK_ADMIN_CLIENT_SECRET}
    # Advanced defaults enable identity management, persistent audit, and metrics.
    # Provide spring.datasource.* for persistent audit, or explicitly disable:
    # audit:
    #   persistent: false
    #   async: false
```

```yaml
enterprise:
  security:
    preset: enterprise
    policy:
      storage: jpa
    multitenancy:
      strategy: token-claims
      claim-name: tenant_id
      isolation: shared-schema
    integrations:
      opa:
        base-url: ${OPA_URL}
      redis:
        url: ${REDIS_URL}
        username: ${REDIS_USERNAME:}
        password: ${REDIS_PASSWORD:}
    # Explicit overrides work in both directions, for example:
    multitenancy:
      enabled: false
```
