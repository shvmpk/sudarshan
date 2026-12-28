---
name: sudarshan-observability
description: >-
  Use this skill when adding or editing Micrometer metrics, OpenTelemetry
  tracing spans, Prometheus scrape configs, or modular Grafana dashboards in
  Sudarshan. Enforces zero-PII labels and verified metric names.
---

# Sudarshan Observability & Grafana Dashboards

## Non-PII Telemetry Contract

- Custom meters live in `SudarshanObservabilityAutoConfiguration.MicrometerSecurityMetrics`.
- Allowed metric labels are strictly low-cardinality: `provider`, `outcome`, `reason`, `stage`. Never emit user IDs, usernames, emails, tokens, secrets, IPs, or tenant IDs.
- Tracing spans use `SecurityTracer.trace(...)`; only tags in `SAFE_TAG_ALLOWLIST` (`provider`, `outcome`, `reason`, `category`, `stage`, `action`, `component`, `correlationId`) are exported.
- Disabled observability features must register zero meters, health indicators, or tracing bridges.

## Prometheus Scrape Targets

`docker/prometheus/prometheus.yml` scrapes:
- `sudarshan-sample-app` (`sample-app:8080/actuator/prometheus`, authenticated Bearer token file `/etc/prometheus/bearer_token`)
- `keycloak` (`keycloak:9000/metrics`)
- `opa` (`opa:8181/metrics`)
- `prometheus` (`127.0.0.1:9090/metrics`)
- `grafana` (`grafana:3000/metrics`, `GF_METRICS_ENABLED=true`)

## Grafana Dashboard Standards

All dashboards live in `docker/grafana/dashboards/` and are auto-provisioned into the `Sudarshan Security Platform` folder using datasource UID `prometheus`:

- `sudarshan-overview.json` — default home dashboard
- `sudarshan-security-engine.json` — auth, denials, policy latency, audit failures
- `sudarshan-spring-runtime.json` — Spring Boot HTTP, JVM, GC, HikariCP
- `sudarshan-keycloak.json` — Keycloak HTTP, JVM, Agroal pool, session tasks
- `sudarshan-opa.json` — OPA request rate, latency quantiles, Go runtime
- `sudarshan-data-services.json` — HikariCP/Agroal + optional Postgres/Redis exporter panels
- `sudarshan-observability.json` — Prometheus TSDB/scrapes & Grafana runtime

Keep `schemaVersion: 39`, unique panel IDs, non-overlapping 24-column `gridPos`, `$datasource` variable, and cross-navigation links synchronized.

## Verification

- Validate JSON syntax and grid layout for every file in `docker/grafana/dashboards/*.json`.
- Update [`docs/observability.md`](../../../docs/observability.md) whenever adding meters, scrape jobs, or dashboards.
- Run:
  ```sh
  ./mvnw -pl security-spring-boot-autoconfigure -am -Dtest=SudarshanAuditAndObservabilityAutoConfigurationTest test
  ```
