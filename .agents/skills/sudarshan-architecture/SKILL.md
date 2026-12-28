---
name: sudarshan-architecture
description: >-
  Use this skill when adding or modifying Sudarshan modules, Spring Boot
  auto-configurations, SPIs, persistence units, or sample-app controllers.
  Covers module boundaries, conditional bean activation, and ordering rules.
---

# Sudarshan Architecture & Module Rules

## Module Boundary Contract

Optional modules may depend **only** on `security-core` among Sudarshan modules:

- **Basic modules:** `security-core`, `security-authentication`, `security-keycloak`, `security-exceptions`, `security-spring-boot-autoconfigure`, `security-spring-boot-starter`.
- **Optional modules:** `security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, `security-audit`.
- Never introduce circular dependencies, core-to-optional dependencies, or direct Basic-to-optional dependencies.
- Keep heavy third-party libraries (JPA, Flyway, Redis, Actuator, OpenTelemetry, SpringDoc) marked `optional` in their owning module and guarded by `@ConditionalOnClass(name = ...)`.

## Conditional Auto-Configuration Pattern

1. Guard every optional configuration class and REST controller with both `@ConditionalOnProperty` and `@ConditionalOnClass(name = "...")`.
2. Use `@ConditionalOnMissingBean` on every default framework bean so consumers can replace any SPI cleanly.
3. Preserve explicit auto-configuration ordering in `security-spring-boot-autoconfigure`:
   - `SudarshanPolicyPersistenceAutoConfiguration`, `SudarshanMultitenancyPersistenceAutoConfiguration`, and `SudarshanAuditPersistenceAutoConfiguration` run `afterName = DataSourceAutoConfiguration` and `before = SudarshanOptionalFeatureAutoConfiguration`.
   - `SudarshanOptionalFeatureAutoConfiguration` runs `after` `SudarshanAutoConfiguration`, the three persistence auto-configs, and `SudarshanRedisAutoConfiguration`.
   - `SudarshanObservabilityAutoConfiguration` runs `after` `SudarshanOptionalFeatureAutoConfiguration` and `afterName` Micrometer metrics/tracing auto-configs.
4. Keep `SudarshanStartupAutoConfigurationTest` updated whenever ordering annotations change.
5. Never place a consuming `@SpringBootApplication` inside `com.shvmpk.sudarshan` (use a distinct package such as `com.shvmpk.sudarshan.example`) or component scanning will preempt auto-configuration order.

## Isolated Persistence Units

- Audit, policy, and multi-tenancy each own a dedicated Flyway migration folder, history table, and JPA `EntityManagerFactory`.
- Always set `.baselineVersion("0")` on `Flyway.configure()` so adding a feature onto an already-migrated schema still executes `V1`.

## Security & Dependency Guardrails

- Never hardcode credentials, secrets, roles, permissions, tenant IDs, realm names, client IDs, or IdP URLs in framework code.
- Enforcer bans Lombok, MapStruct, H2, Spring Cloud, JJWT, OPA Java clients, deprecated Keycloak adapters, and production-scope `keycloak-admin-client`.
- `security-example-app` must depend solely on `security-spring-boot-starter` for security and must not define `SecurityFilterChain`, `@EnableWebSecurity`, or `JwtDecoder`.

## Verification

```sh
./mvnw -pl security-integration-tests -am -Dtest=ArchitectureDependencyTest,NegativeSecuritySuiteTest test
./mvnw -pl security-spring-boot-autoconfigure -am -Dtest=SudarshanStartupAutoConfigurationTest test
```

Reference: [`docs/architecture.md`](../../../docs/architecture.md).
