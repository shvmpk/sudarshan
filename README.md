# Sudarshan — Enterprise Security Framework

[![Java 21](https://img.shields.io/badge/Java-21%20LTS-0f766e.svg)](https://adoptium.net/)
[![Spring Boot 4.2.1](https://img.shields.io/badge/Spring%20Boot-4.2.1-0f766e.svg)](https://spring.io/projects/spring-boot)
[![Keycloak 26.8.3](https://img.shields.io/badge/Keycloak-26.8.3-0f766e.svg)](https://www.keycloak.org/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

Modular, deny-by-default authentication and authorization framework for **Java 21** and **Spring Boot 4.2.1**, delivered as a multi-module Maven reactor consumed through a single Spring Boot starter.

Keycloak provides centralized identity, credentials, MFA cryptography, SSO brokering, and token/session issuance. Sudarshan embeds OAuth 2.0 / OIDC / JWT resource-server security, RBAC, groups, permissions, ABAC, dynamic policy management (with OPA & Redis adapters), multi-tenant isolation, tamper-evident SHA-256 audit logging, standardized errors, and conditional observability.

## Quick Start

Add the starter dependency to your Spring Boot 4.2.1 application:

```xml
<dependency>
  <groupId>com.shvmpk.sudarshan</groupId>
  <artifactId>security-spring-boot-starter</artifactId>
  <version>1.0.0</version>
</dependency>
```

Configure Keycloak and pick a preset in `application.yaml`:

```yaml
enterprise:
  security:
    preset: basic
    keycloak:
      server-url: ${KEYCLOAK_URL}
      realm: ${KEYCLOAK_REALM}
      client-id: ${KEYCLOAK_CLIENT_ID}
      issuer-uri: ${KEYCLOAK_ISSUER_URI}
    cors:
      allowed-origins:
        - https://app.example.com
      allow-credentials: false
```

No duplicated `SecurityFilterChain`, `JwtDecoder`, or authorization filter configuration is required in consuming applications.

## Presets at a Glance

| Preset | Active Capabilities | External Services |
| --- | --- | --- |
| `basic` (default) | Keycloak JWT resource server, strict issuer/audience/algorithm/expiry validation, deny-by-default endpoints, secure headers, strict CORS, CSRF mode, correlation IDs, safe errors, startup validation | Keycloak only |
| `advanced` | Basic + RBAC, groups, permissions, custom annotations (`@RequirePermission`, `@RequireGroup`, `@RequireAnyRole`, `@RequireOwnership`), Keycloak identity admin APIs, persistent/async audit, Micrometer metrics | Keycloak + PostgreSQL |
| `enterprise` | Advanced + ABAC, dynamic policy management (versioning, rollback, simulation, tests), multi-tenancy (3 isolation strategies), MFA step-up (RFC 9470), SSO & federation, OPA, Redis cache/invalidation, OpenTelemetry tracing | Keycloak + PostgreSQL + Redis + OPA (+ optional Prometheus & Grafana) |

Precedence: **explicit property > preset default > framework default**. Core protections cannot be disabled.

## Documentation Site (VitePress + Mermaid + Swagger UI)

The `docs/` directory is a complete VitePress documentation site with Mermaid architecture diagrams and an embedded interactive OpenAPI 3.1 Swagger UI viewer.

```sh
cd docs
bun install
bun run dev      # Local dev server with live reload
bun run build    # Production static build -> docs/.vitepress/dist
```

Key pages:
- **Getting Started & Upgrades** (`docs/getting-started.md`)
- **Architecture** (`docs/architecture.md`)
- **Configuration Reference** (`docs/configuration.md`) — 59 typed YAML properties, preset matrix, and R1–R22 validation rules
- **Integration Guides** (`docs/guides.md`) — Keycloak, MFA, SSO/federation, RBAC/ABAC, multi-tenancy, policies, audit, extensions, troubleshooting
- **Observability & Grafana** (`docs/observability.md`) — metrics catalog, tracing, Prometheus scraping, and 7 modular dashboards
- **API Reference** (`docs/api-reference.md` + `docs/public/openapi.yaml`) — interactive Swagger UI
- **Compatibility & Verification** (`docs/compatibility.md`) — dependency/container baseline, E2E/load results, and OWASP status

## Local Stack & Grafana Dashboards

```sh
cp docker/.env.example docker/.env
# Replace every placeholder in docker/.env before running.

# Basic (Keycloak + sample app)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile basic up --build

# Advanced (+ PostgreSQL 19)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile advanced up --build

# Enterprise (+ Redis 8.12.2, OPA 1.23.3, Prometheus 3.17.0, Grafana 13.4.0)
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile enterprise up --build
```

In `enterprise` mode, Grafana auto-provisions Prometheus (`uid: prometheus`) and loads **7 modular dashboards** from `docker/grafana/dashboards/`: Overview, Security Engine, Spring Runtime, Keycloak, OPA, Data Layer, and Observability Stack.

## Build & Verification

```sh
# Unit tests, Enforcer rules, JaCoCo, and CycloneDX SBOM
./mvnw test

# Full reactor build including Testcontainers integration tests
./mvnw clean verify

# OWASP Dependency-Check vulnerability scan (uses dependency-check-suppression.xml)
NVD_API_KEY=<key> ./mvnw -Psecurity-scan verify

# Comprehensive Docker Compose E2E suite (basic, advanced, enterprise, chaos, k6 load)
python3 scripts/e2e-verify.py --stage all
```

## Repository Governance

- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [License (Apache 2.0)](LICENSE)
