---
layout: home

hero:
  name: Sudarshan
  text: Enterprise Security Framework
  tagline: Modular, deny-by-default authentication, authorization, multi-tenancy, dynamic policy management, and tamper-evident auditing for Java 21 and Spring Boot 4.2.1.
  image:
    src: /logo.svg
    alt: Sudarshan Shield
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started
    - theme: alt
      text: Architecture
      link: /architecture
    - theme: alt
      text: API Reference
      link: /api-reference

features:
  - icon: 🛡️
    title: One Starter Dependency
    details: Add security-spring-boot-starter and activate capabilities purely via YAML presets (basic, advanced, enterprise) with zero duplicated security configuration.
  - icon: 🔑
    title: Keycloak-Native Identity
    details: Asymmetric JWT validation (RS/PS/ES), OIDC discovery, PKCE S256 SSO, federation registry, RFC 9470 MFA step-up, and REST-based identity administration.
  - icon: 🧩
    title: Modular & Strictly Isolated
    details: True multi-module Maven reactor where optional modules depend only on security-core and stay completely inactive until explicitly enabled.
  - icon: ⚖️
    title: Dynamic Policy & OPA
    details: Versioned policy storage with simulation, declarative tests, atomic rollback, Redis Pub/Sub invalidation, and fail-closed OPA/Keycloak UMA adapters.
  - icon: 🏢
    title: Multi-Tenant Isolation
    details: Shared-schema, schema-per-tenant, and database-per-tenant strategies with identity-verified tenant resolution and cross-tenant spoofing denial.
  - icon: 📊
    title: Audit & Observability
    details: SHA-256 hash-chained append-only audit logs with redaction, non-PII Micrometer metrics, OpenTelemetry tracing, and 7 modular Grafana dashboards.
---

## Architecture Snapshot

```mermaid
flowchart LR
    C[Client / SPA / Service] -->|Bearer JWT| APP[Consuming App + Sudarshan Starter]
    APP -->|OIDC / JWKS / Admin REST| KC[Keycloak 26.8.3]
    APP -->|Policy Eval| OPA[OPA 1.23.3]
    APP -->|Cache / Invalidation| REDIS[Redis 8.12.2]
    APP -->|Audit / Policy / Tenants| PG[PostgreSQL 19]
    PROM[Prometheus 3.17.0] -->|Authenticated Scrape| APP
    PROM --> KC
    PROM --> OPA
    GF[Grafana 13.4.0] --> PROM
```

## Quick Start

```xml
<dependency>
  <groupId>com.shvmpk.sudarshan</groupId>
  <artifactId>security-spring-boot-starter</artifactId>
  <version>1.0.0</version>
</dependency>
```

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

::: tip Preset Precedence
**Explicit YAML / environment variable > preset default > framework default.** Core Basic-tier protections remain locked on across every preset.
:::
