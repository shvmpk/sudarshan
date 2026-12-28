# Getting Started & Upgrades

Sudarshan integrates into any **Java 21** / **Spring Boot 4.2.1** application through a single Maven starter dependency. Consuming applications never duplicate `SecurityFilterChain`, `JwtDecoder`, or authorization filter wiring.

## 1. Add the Starter

```xml
<dependency>
  <groupId>com.shvmpk.sudarshan</groupId>
  <artifactId>security-spring-boot-starter</artifactId>
  <version>1.0.0</version>
</dependency>
```

## 2. Choose a Preset

Configure Keycloak and select a preset in `application.yaml`. Presets supply defaults for feature flags only; explicit properties always take precedence (**explicit property > preset default > framework default**).

| Preset | Active Capabilities | Required External Services |
| --- | --- | --- |
| `basic` (default) | Keycloak OAuth 2.0 / OIDC JWT resource server, strict issuer/audience/algorithm/expiry validation, deny-by-default endpoints, security headers, strict CORS, CSRF mode, correlation IDs, standardized errors, startup validation | Keycloak only |
| `advanced` | Basic + RBAC, groups, permissions, custom authorization annotations, Keycloak identity administration APIs, structured/persistent/async audit logging, Micrometer metrics | Keycloak + PostgreSQL |
| `enterprise` | Advanced + ABAC, dynamic policy management, multi-tenancy (3 isolation strategies), MFA step-up (RFC 9470), SSO & federation, OPA adapter, Redis cache & Pub/Sub invalidation, OpenTelemetry tracing | Keycloak + PostgreSQL + Redis + OPA (+ optional Prometheus & Grafana) |

::: warning Locked Core Protections
`enterprise.security.enabled`, `authentication.oauth2.enabled`, `authentication.oidc.enabled`, `jwt.validate-issuer`, `jwt.validate-audience`, `cors.enabled`, and `multitenancy.enforce-isolation` cannot be disabled in any preset.
:::

## 3. Run Locally with Docker Compose

The repository includes a local-first Docker Compose stack in `docker/docker-compose.yml` with pinned multi-architecture images and environment-required credentials.

```sh
cp docker/.env.example docker/.env
# Populate every placeholder in docker/.env before starting.

# Basic stack (Keycloak + sample app only)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile basic up --build

# Advanced stack (+ PostgreSQL 19)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile advanced up --build

# Enterprise stack (+ Redis 8.12.2, OPA 1.23.3, Prometheus 3.17.0, Grafana 13.4.0)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile enterprise up --build
```

For `enterprise`, generate a short-lived Keycloak confidential service token into `docker/prometheus/bearer_token` before starting Prometheus so `/actuator/prometheus` stays strictly authenticated.

## 4. Upgrading Between Presets

Switching presets requires **zero** framework code changes:

1. **Basic → Advanced:** Set `enterprise.security.preset: advanced`, supply `spring.datasource.*` and `enterprise.security.keycloak.admin.*` environment variables, and declare your domain role/group/permission mappings (plus an `IdentityAdministrationPermissionResolver` bean).
2. **Advanced → Enterprise:** Set `enterprise.security.preset: enterprise`, supply `policy.storage`, `multitenancy.strategy`, `integrations.opa.base-url`, and `integrations.redis.url` (or explicitly override individual flags to `false`).
3. **Database schema isolation:** Each persistent Sudarshan feature runs its own Flyway history table (`baselineVersion("0")`) and isolated JPA `EntityManagerFactory`. If your application also uses Spring Boot's default JPA auto-configuration, keep your entities in a package separate from `com.shvmpk.sudarshan` (or exclude `HibernateJpaAutoConfiguration` / `DataJpaRepositoriesAutoConfiguration` when your app has no entities of its own).

## 5. Slimming Dependencies via Maven Exclusions

Every optional functional module (`security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, `security-audit`) can be removed with standard Maven `<exclusions>` when its YAML flags remain `false`. See [Configuration Reference](/configuration#basic-only-dependency-graph) for the full exclusion snippet and Basic-only dependency tree.

## 6. Build & Verification Commands

```sh
# Unit tests, Enforcer rules, JaCoCo, and CycloneDX SBOM
./mvnw test

# Full reactor build including Testcontainers integration tests
./mvnw clean verify

# OWASP Dependency-Check vulnerability scan (NVD API key recommended)
NVD_API_KEY=<key> ./mvnw -Psecurity-scan verify

# Build and preview this documentation site
cd docs && bun install && bun run build && bun run preview
```
