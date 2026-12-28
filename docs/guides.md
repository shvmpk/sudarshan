# Integration & Operational Guides

Practical setup, security configuration, extension, and troubleshooting guides for deploying Sudarshan in enterprise environments.

## Keycloak Realm & Client Setup

Start Keycloak using `docker/docker-compose.yml` (`quay.io/keycloak/keycloak:26.8.3`). Render a hardened realm JSON strictly from environment variables:

```sh
export SUDARSHAN_REALM=my-enterprise-realm
export SUDARSHAN_API_CLIENT_ID=my-api
export SUDARSHAN_PUBLIC_CLIENT_ID=my-spa
export SUDARSHAN_PUBLIC_REDIRECT_URI=https://app.example.com/callback
export SUDARSHAN_PUBLIC_WEB_ORIGIN=https://app.example.com
export SUDARSHAN_SERVICE_CLIENT_ID=my-service
export SUDARSHAN_SERVICE_CLIENT_SECRET=<from-secret-manager>
./docker/keycloak/bootstrap-realm.sh
```

Recommended realm settings (applied by `docker/keycloak/realm-template.json`):

- Authorization Code Flow with PKCE `S256` for browser/public clients.
- Client Credentials Flow for confidential service-to-service clients.
- Implicit flow and direct access grants (password grant) **disabled**.
- Refresh token rotation enabled (`revokeRefreshToken: true`, `refreshTokenMaxReuse: 0`).
- Audience mapper adding `SUDARSHAN_API_CLIENT_ID` to access tokens.

::: tip Keycloak 26 Least-Privilege Scopes
When `fullScopeAllowed` is `false`, declare explicit `scopeMappings` for realm roles issued to each client. Service accounts calling Keycloak Admin REST APIs require the `kc-admin-api` default client scope alongside their `realm-management` roles.
:::

## MFA & Step-Up Authentication

Enable `enterprise.security.mfa.enabled=true`. Configure TOTP, WebAuthn/passkeys, conditional MFA, recovery codes, and email/SMS verification directly in Keycloak — Sudarshan implements zero custom MFA cryptography.

Register `MfaPolicyRule` beans scoped by tenant, application, user, group, role, or request path prefix. When a token lacks the required `acr`, `amr`, or fresh `auth_time`, `MfaEnforcementFilter` returns HTTP `401` (`MFA_REQUIRED`) with an RFC 9470 `WWW-Authenticate` step-up challenge (`error="insufficient_user_authentication", acr_values=..., max_age=...`).

## SSO & Identity Federation

Enable `enterprise.security.authentication.sso.enabled=true` and `enterprise.security.authentication.federation.enabled=true`.

- Register external IdPs (Google, Microsoft Entra ID, LDAP, Active Directory, external OIDC, SAML) via `IdentityProviderRegistry` (`IdentityProviderConfig`), scoped globally or per tenant.
- `KeycloakSsoService` builds PKCE `S256` login URIs (`kc_idp_hint`, `acr_values`, `max_age`) and RP-Initiated Single Logout URIs while rejecting any redirect origin outside `enterprise.security.cors.allowed-origins`.
- `KeycloakSessionService` coordinates refresh, RFC 7009 revocation, logout, and Keycloak Admin session termination with redacted audit events.

## RBAC, Groups, Permissions & ABAC

Enable `enterprise.security.authorization.enabled=true` plus individual flags:

- **RBAC (`authorization.rbac.enabled=true`):** Populate `RoleMappingRegistry` (hierarchy links, role-to-permission mappings) and optional `EndpointRoleRule` beans. Supports realm, client, and configured role provenance.
- **Groups (`authorization.groups.enabled=true`):** Populate `GroupMappingRegistry` (nested hierarchies, slash-delimited path inheritance such as `/FINANCE/PAYROLL` → `/FINANCE`, group-to-role and group-to-permission mappings) and `EndpointGroupRule` beans.
- **Permissions (`authorization.permissions.enabled=true`):** Register application-defined `PermissionDefinition` entries in `PermissionRegistry`. Each permission maps one unique `(permission, scope)` pair to a target resource and action.
- **Annotations (`authorization.annotations.enabled=true`):** Annotate controllers or services with `@RequirePermission`, `@RequireGroup`, `@RequireAnyRole`, and `@RequireOwnership`. Startup fails fast (rule R5) if a bean carries an annotation whose backing feature is disabled.
- **ABAC (`authorization.abac.enabled=true`):** Register dynamic attribute definitions in `AbacAttributeRegistry`, custom `AttributeProvider`s, `OwnershipResolver`, and custom `AbacConditionEvaluator`s.

## Multi-Tenancy Integration

Enable `enterprise.security.multitenancy.enabled=true` and configure:

- **Resolution strategy:** `token-claims` (`claim-name`, automatically allowlisted by the default `KeycloakAttributeConverter`), `header` (`header-name`, always verified against authenticated identity), `subdomain` (`base-domain`, single-label DNS check), or `custom` (`TenantResolver` bean).
- **Isolation strategy:** `shared-schema` (mandatory tenant discriminator), `schema-per-tenant` (strict SQL identifier sanitization + parameterized `set_config('search_path', ?, false)`), or `database-per-tenant` (`TenantDataSourceRegistry` + fail-closed `TenantRoutingDataSource` with no default fallback database).
- **Platform administration:** Register an explicit `PlatformAdministrationAuthorizer` bean when designated roles may execute platform-wide operations (tenant registration/listing/deletion, full audit chain verification, retention purge). Without it, tenant-scoped callers are denied platform-wide scope fail closed.
- **Async propagation:** Wrap async tasks using `TenantContextPropagator.wrap(...)`.
- **Admin API:** `/api/admin/tenants` (see [API Reference](/api-reference)).

## Dynamic Policy Management

Enable `enterprise.security.policy.enabled=true` with `storage: jpa` (or `custom`) and choose `provider`:

- `internal`: `DefaultPolicyEngine` supporting global/tenant/application inheritance, priority ordering, deny-overrides on ties, wrapped in `CachingPolicyEngine` (bounded local LRU cache by default, Redis + Pub/Sub invalidation when `integrations.redis.enabled=true`).
- `opa`: `OpaPolicyClient` + `OpaPolicyEngine` over Spring `RestClient` (requires `integrations.opa.enabled=true`; fails closed on outage, timeout, or non-boolean responses).
- `keycloak`: `KeycloakAuthorizationServicesClient` (UMA ticket `response_mode=decision`).
- `custom`: Application-supplied `PolicyEngine` bean.

Use `/api/admin/policies` to create policies (v1 active), append inactive versions, inspect history, activate, atomically roll back, deactivate, delete, dry-run `/simulate`, and execute declarative `/test` suites.

## Audit Logging

Enable `enterprise.security.audit.enabled=true` (`persistent: true` for append-only SHA-256 hash-chained PostgreSQL storage, `async: true` for bounded queue delivery).

- `AuditRedactor` scrubs passwords, secrets, tokens, cookies, credentials, and inline Bearer/JWT patterns prior to logging, persistence, or export.
- Mutating administrative writes use `publishRequired(...)` (synchronous retry, failing closed with `503 AUDIT_FAILURE` before mutating state). Ordinary runtime auth/authz traffic uses `publish(...)` (structured fallback log + `sudarshan_audit_failures_total` metric).
- Admin API (`/api/admin/audit/**`) supports filtered search, hash-chain integrity verification (`/verify`), formula-safe CSV / JSONL export (`/export`), and retention purge (`/retention/purge`).

See [Observability & Grafana](/observability) for metrics, tracing, Prometheus scraping, and all 7 dashboards.

## Sample Application Walkthrough

`security-example-app` (`com.shvmpk.sudarshan.example`) demonstrates plug-and-play integration with zero duplicated `SecurityFilterChain`, `@EnableWebSecurity`, or `JwtDecoder` code:

- `application-basic.yaml`: Excludes datasource/JPA/Flyway/Redis auto-configuration; serves `/api/public/info` and `/api/me`.
- `application-advanced.yaml`: Activates `SampleDomainConfiguration`, `SampleProtectedBusinessController` (`@RequireAnyRole`, `@RequireGroup`, `@RequirePermission`, `@RequireOwnership`), persistent async audit, Keycloak identity admin (`/api/admin/identity/**`), and `/actuator/prometheus`.
- `application-enterprise.yaml`: Adds `SampleMfaController` (`/api/business/mfa-protected`), ABAC, dynamic policies (`/api/admin/policies`), multi-tenancy (`/api/admin/tenants`), MFA, SSO, federation, OPA, Redis, and OpenTelemetry tracing.

## Custom Extension SPIs

Every default uses `@ConditionalOnMissingBean` — declare a Spring `@Bean` implementing the SPI to override or extend:

| Area | Extension Points |
| --- | --- |
| JWT & Auth | `JwtRoleConverter`, `JwtGroupConverter`, `JwtAttributeConverter`, `JwtDecoder` |
| HTTP Pipeline | `RateLimiter`, `AuthorizeHttpRequestsCustomizer`, `PostAuthenticationFilter` |
| Authorization | `AuthorizationCoordinator`, `AuthorizationContributor`, `OwnershipResolver`, `RoleGrantSource`, `GroupMembershipSource`, `PermissionGrantSource`, `PlatformAdministrationAuthorizer` |
| ABAC & Policy | `AttributeProvider`, `AbacConditionEvaluator`, `PolicyEngine`, `PolicyStorage`, `PolicyMutationListener`, `CacheAdapter`, `CacheInvalidationPublisher` |
| Multi-Tenancy | `TenantResolver`, `TenantMembershipValidator`, `TenantIsolationStrategy`, `TenantRepository` |
| Audit & Telemetry | `AuditPublisher`, `AuditSink`, `AuditStore`, `SecurityMetrics`, `SecurityTracer` |
| Admin Permissions | `IdentityAdministrationPermissionResolver`, `PolicyAdministrationPermissionResolver`, `TenantAdministrationPermissionResolver`, `AuditAdministrationPermissionResolver` |

## Troubleshooting

| Symptom | Cause / Remediation |
| --- | --- |
| `enterprise.security.* must remain true` | Attempted to disable a locked core protection (R1/R7). Remove the override. |
| `... requires module security-X and class Y` | Feature enabled while its optional Maven module was excluded (R14). Restore the module or disable the property. |
| `Authorization annotation @RequireX ... requires ...` | Bean carries a security annotation whose backing feature is disabled (R5). Enable the backing feature and `annotations.enabled=true`. |
| `503 AUDIT_FAILURE` on admin writes | Required audit sink/DB is unavailable during a mutating admin call. Restore PostgreSQL/sink health. |
| `401 MFA_REQUIRED` with `insufficient_user_authentication` | Token `acr`, `amr`, or `auth_time` does not satisfy the matched `MfaPolicyRule`. Trigger step-up login at Keycloak. |
| `403 TENANT_ACCESS_DENIED` | Header, subdomain, target resource, or admin scope disagrees with the validated authenticated tenant. |
| `503` / `POLICY_ENGINE_UNAVAILABLE` | OPA, Keycloak UMA, or Redis (`FAIL_CLOSED`) is unreachable or returned invalid data. Check service health. |
| `inMemoryAuditStore` or `missing table` on startup | Ensure consuming `@SpringBootApplication` is in your own package (not `com.shvmpk.sudarshan`) so Spring Boot auto-configuration ordering is preserved. |
