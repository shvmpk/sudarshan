# Architecture

Sudarshan is an embedded Enterprise Security Framework built on **Java 21**, **Spring Boot 4.2.1**, **Spring Security 7.2.1**, and **Keycloak 26.8.3**.

- **Keycloak** owns identities, credentials, MFA cryptography, SSO brokering, federation, and token/session issuance.
- **Sudarshan** owns JWT verification, deny-by-default HTTP/method security, RBAC/groups/permissions/ABAC, dynamic policy evaluation, multi-tenant isolation, tamper-evident audit logging, standardized errors, and conditional observability.
- **Consuming applications** own business logic, domain entities, role/permission catalogs, and application databases.

## Multi-Module Maven DAG

```mermaid
flowchart TD
    APP[security-example-app] --> STARTER[security-spring-boot-starter]
    IT[security-integration-tests] --> STARTER
    IT --> APP
    STARTER --> AUTO[security-spring-boot-autoconfigure]
    STARTER --> CORE[security-core]
    STARTER --> AUTH[security-authentication]
    STARTER --> KC[security-keycloak]
    STARTER --> EXC[security-exceptions]
    STARTER --> AUTHZ[security-authorization]
    STARTER --> ABAC[security-abac]
    STARTER --> POL[security-policy]
    STARTER --> MT[security-multitenancy]
    STARTER --> AUD[security-audit]

    AUTH --> CORE
    EXC --> CORE
    KC --> AUTH
    KC --> CORE
    AUTHZ --> CORE
    ABAC --> CORE
    POL --> CORE
    MT --> CORE
    AUD --> CORE
```

### Enforced Dependency Rules

Verified automatically by Maven Enforcer and `ArchitectureDependencyTest`:

1. Zero circular dependencies across the reactor.
2. Optional modules (`security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, `security-audit`) depend **only** on `security-core` among Sudarshan modules.
3. Basic modules (`security-core`, `security-authentication`, `security-keycloak`, `security-exceptions`) never depend on optional modules.
4. `security-spring-boot-autoconfigure` marks optional modules and heavy third-party libraries (JPA, Flyway, Redis, Actuator, OpenTelemetry, SpringDoc) as `optional` and isolates them behind `@ConditionalOnProperty` + `@ConditionalOnClass(name = ...)`.
5. `security-example-app` depends solely on `security-spring-boot-starter` for security.

## Module Responsibilities

| Module | Tier | Responsibility |
| --- | --- | --- |
| `security-core` | Basic | Pure-JDK immutable models, SPIs (`AuthorizationCoordinator`, `PlatformAdministrationAuthorizer`, `PolicyEngine`, `PolicyStorage`, `TenantResolver`, `TenantContextAccessor`, `AuditPublisher`, `AuditSink`, `CacheAdapter`, `SecurityMetrics`, `SecurityTracer`, `RateLimiter`, `IdentityManagementClient`), safe error codes |
| `security-authentication` | Basic | Nimbus-backed JWT decoding (`RS/PS/ES` allowlist, lazy discovery, multi-issuer routing), OAuth 2.0 + PKCE/client credentials/refresh/revocation/logout client, CORS/CSRF/security headers, `PostAuthenticationFilter` SPI |
| `security-keycloak` | Basic + Optional | Realm/client role, group, and attribute converters; OIDC discovery/client factory; Keycloak Admin REST identity client; UMA Authorization Services adapter; MFA/step-up evaluator (RFC 9470); SSO/SLO service; tenant-aware federation registry; session lifecycle service |
| `security-exceptions` | Basic | Correlation ID propagation/MDC cleanup, `ApiErrorResponse` contract, `ErrorResponseWriter`, `@RestControllerAdvice` `SudarshanExceptionHandler`, RFC 6750 `SudarshanAuthenticationEntryPoint`, `SudarshanAccessDeniedHandler`, `RateLimitFilter` |
| `security-authorization` | Advanced | RBAC (`RoleMappingRegistry`, hierarchy, provenance), groups (nested & slash-path inheritance), generic permission registry/evaluator, `@RequirePermission`/`@RequireGroup`/`@RequireAnyRole`/`@RequireOwnership`, method-security interceptor |
| `security-abac` | Enterprise | Dynamic attribute registry/resolver, built-in and custom `AttributeProvider`s, typed operators, time/ownership conditions, `AbacAuthorizationContributor` |
| `security-policy` | Enterprise | Policy validation/model, `PolicyManager` (versioning, atomic rollback, mutation listeners), `DefaultPolicyEngine`, `PolicySimulationService` (isolated dry-run & test suite), JPA/Flyway persistence, `OpaPolicyClient`/`OpaPolicyEngine`, `LocalBoundedCacheAdapter`, `CachingPolicyEngine`, Redis cache & Pub/Sub invalidation |
| `security-multitenancy` | Enterprise | `TenantContextHolder`/propagator, token-claim/header/subdomain resolvers with membership verification, `TenantResolutionChain`, SQL identifier sanitizer, shared-schema/schema-per-tenant/database-per-tenant isolation adapters, `TenantRoutingDataSource`, JPA tenant registry & lifecycle service, `TenantConsistencyAuthorizationContributor` |
| `security-audit` | Advanced | `AuditRedactor`, `StructuredAuditLogger`, `ReliableAuditPublisher` (sync or bounded async queue, retries, fallback log, failure metric, drain on shutdown, fail-closed `publishRequired`), SHA-256 `AuditHashChain`, `AuditStore` (in-memory & append-only JPA/Flyway), retention purge, redacted JSONL/CSV export |
| `security-spring-boot-autoconfigure` | Basic | 25 typed `@ConfigurationProperties` classes (59 properties), `PresetDefaultsEnvironmentPostProcessor`, `SudarshanOpenApiEnvironmentPostProcessor`, R1–R22 startup validator, annotation safety scanner, failure analyzer, conditional auto-configurations, secured admin REST controllers |
| `security-spring-boot-starter` | Basic | Single Maven starter aggregating functional modules and auto-configuration |
| `security-example-app` | Sample | Reference consumer (`com.shvmpk.sudarshan.example`) using `basic`, `advanced`, and `enterprise` YAML profiles with zero copied security code |
| `security-integration-tests` | Test | Architecture checks, Basic standalone proof, modularity/preset/validation matrix, negative security suite, and Testcontainers ITs |

## Runtime Flows

### Authentication Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant F as Sudarshan Filter Chain
    participant K as Keycloak (IdP)

    C->>K: Auth Code + PKCE S256 (or Client Credentials)
    K-->>C: Signed JWT Access Token
    C->>F: Request + Bearer JWT
    F->>F: CorrelationIdFilter & optional RateLimitFilter
    F->>K: Lazy OIDC Discovery / Cached JWKS
    F->>F: Verify signature, allowed alg, iss, aud, exp, nbf, typ, required claims
    F->>F: Optional PostAuthenticationFilter (Tenant resolution, MFA step-up)
    alt Valid
        F-->>C: Proceed to endpoint/method authorization
    else Invalid / Expired / Missing MFA
        F-->>C: 401 safe JSON + RFC 6750 / RFC 9470 WWW-Authenticate
    end
```

### Centralized Authorization Flow

```mermaid
sequenceDiagram
    participant H as Endpoint / Method Security
    participant C as AuthorizationCoordinator
    participant X as Active Contributors
    participant A as AuditPublisher

    H->>C: AuthorizationRequest (principal, resource, action, tenant, app, attributes)
    C->>X: Evaluate Tenant, RBAC, Groups, Permissions, Ownership, ABAC, Policy
    Note over C,X: Null or throwing contributor -> DENY (fail closed)
    alt Any DENY or no explicit ALLOW
        C-->>H: DENY + safe reason codes
        H->>A: Publish DENIED event
    else Explicit ALLOW and zero DENY
        C-->>H: ALLOW + safe reason codes
        H-->>H: Execute business handler
    end
```

### Dynamic Policy & Cache Invalidation

```mermaid
sequenceDiagram
    participant Admin as Policy Admin API
    participant PM as PolicyManager (PostgreSQL)
    participant Bus as Redis Pub/Sub
    participant N1 as App Instance A
    participant N2 as App Instance B

    Admin->>PM: Activate / Rollback Policy Version
    PM->>PM: Pre-commit required audit write
    PM->>N1: Local mutation event (epoch++ & clear)
    PM->>Bus: Broadcast CacheInvalidationMessage
    Bus-->>N2: Remote invalidation (epoch++ & clear)
```

## Framework-Owned Isolated Persistence

Persistence activates only when the owning feature is enabled and a `DataSource` is configured. Each store uses its own Flyway location, dedicated history table (`baselineVersion("0")`), and isolated JPA `EntityManagerFactory` so consuming applications retain full ownership of their own migrations and entities:

| Feature | Flyway Location | History Table | Tables |
| --- | --- | --- | --- |
| Persistent Audit | `classpath:db/migration/sudarshan/audit` | `sudarshan_audit_flyway_history` | `sudarshan_audit_chain_head`, `sudarshan_audit_events` |
| Dynamic Policy (`storage=jpa`) | `classpath:db/migration/sudarshan/policy` | `sudarshan_policy_flyway_history` | `sudarshan_policies`, `sudarshan_policy_versions` |
| Multi-Tenancy | `classpath:db/migration/sudarshan/multitenancy` | `sudarshan_tenant_flyway_history` | `sudarshan_tenants` |

## Security Design Principles

- **Deny by default:** Every endpoint, authorization contributor combination, tenant lookup, OPA/Keycloak outage, and disabled annotation denies unless explicitly allowed.
- **No forbidden dependencies:** Zero deprecated Keycloak adapters, production `keycloak-admin-client`, OPA Java SDK, custom password/MFA crypto, Lombok, MapStruct, H2, or Spring Cloud.
- **Auto-configuration ordering:** Always place consuming `@SpringBootApplication` classes in your own application package (never `com.shvmpk.sudarshan`) so component scanning cannot preempt Spring Boot auto-configuration ordering.
- **Zero secret leakage:** Passwords, secrets, bearer tokens, private keys, and raw exception details never appear in `toString()`, logs, audit exports, metric labels, trace tags, startup errors, or API error bodies.
- **Least-privilege audit DB role:** Grant runtime PostgreSQL users only `INSERT` and `SELECT` on `sudarshan_audit_events` (plus `UPDATE` on `sudarshan_audit_chain_head`); run retention purges under a separate maintenance role.
