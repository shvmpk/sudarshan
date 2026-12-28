# Observability & Grafana Dashboards

Sudarshan provides strictly conditional Micrometer metrics, OpenTelemetry tracing, authenticated Prometheus scraping, and **7 modular Grafana dashboards** under `docker/grafana/dashboards/`.

Disabled observability features register zero meters, health indicators, or tracing bridges.

## Telemetry Topology

```mermaid
flowchart LR
    APP[sample-app :8080<br/>/actuator/prometheus] -->|Bearer token| PROM[Prometheus 3.17.0<br/>:9090]
    KC[Keycloak :9000<br/>/metrics] --> PROM
    OPA[OPA :8181<br/>/metrics] --> PROM
    PROM --> PROM
    GF[Grafana 13.4.0<br/>:3000/metrics] --> PROM
    APP -->|OTLP/HTTP :4318| OTEL[OTLP Collector / Backend]
    GF -->|UID: prometheus| PROM
```

## Micrometer Metrics Catalog

All custom Sudarshan meters enforce **low-cardinality, non-PII labels only**. User IDs, tokens, secrets, IPs, and tenant IDs are never emitted as labels.

| Metric | Type | Labels | Purpose |
| --- | --- | --- | --- |
| `sudarshan_authentication_total` | Counter | `provider`, `outcome`, `reason` | Authentication successes and failure counts |
| `sudarshan_authorization_denied_total` | Counter | `reason` | Authorization denials emitted by contributors/policy engine |
| `sudarshan_policy_evaluation_duration_seconds` | Timer | `provider`, `outcome` | Policy engine latency and decision outcomes (`internal`, `opa`, `keycloak`) |
| `sudarshan_audit_failures_total` | Counter | `stage` | Async/sink audit failures triggering structured fallback logs |
| `sudarshan_security_request_duration_seconds` | Timer | `outcome` | End-to-end security request latency |

Spring Boot, Tomcat, JVM, HikariCP, and Spring Security (`spring_security_http_secured_requests_seconds`) metrics are automatically available on `/actuator/prometheus` when `enterprise.security.observability.metrics.enabled=true`.

## Distributed Tracing

When `enterprise.security.observability.tracing.enabled=true` and OpenTelemetry is on the classpath, `MicrometerSecurityTracer` wraps policy evaluations (`sudarshan.policy.evaluate`) and propagates trace context across async tasks. Only allowlisted low-cardinality tags (`provider`, `outcome`, `reason`, `category`, `stage`, `action`, `component`, `correlationId`) are ever attached to spans.

## Prometheus Configuration

`docker/prometheus/prometheus.yml` scrapes every natively instrumented service out of the box:

- `sudarshan-sample-app` (`sample-app:8080/actuator/prometheus`, authenticated via `Bearer` `credentials_file: /etc/prometheus/bearer_token`)
- `keycloak` (`keycloak:9000/metrics`, enabled via `KC_METRICS_ENABLED=true`)
- `opa` (`opa:8181/metrics`)
- `prometheus` (`127.0.0.1:9090/metrics`)
- `grafana` (`grafana:3000/metrics`, enabled via `GF_METRICS_ENABLED=true`)

Commented scrape blocks are included for optional `postgres-exporter:9187` and `redis-exporter:9121` sidecars.

## Modular Grafana Dashboards

Grafana auto-provisions the `Prometheus` datasource (`uid: prometheus`) and loads all dashboards from `docker/grafana/dashboards/` into the **Sudarshan Security Platform** folder. `sudarshan-overview.json` is set as the default home dashboard.

Every dashboard includes a `$datasource` variable, top cross-navigation links across all 7 dashboards, `10s` auto-refresh, and threshold-driven coloring.

| Dashboard File | UID | Service / Focus | Key Panels |
| --- | --- | --- | --- |
| `sudarshan-overview.json` | `sudarshan-overview` | Platform Overview & SRE | Availability matrix for all 5 scraped services, HTTP RPS, 5xx %, mean latency, AuthZ denials, policy latency, audit failures, traffic & security trends, target inventory table |
| `sudarshan-security-engine.json` | `sudarshan-security` | Sudarshan Security & AuthZ Engine | Auth successes/failures, AuthZ denial breakdown by reason code, policy eval rate & latency by `$provider`, secured Spring Security requests, audit failures by stage |
| `sudarshan-spring-runtime.json` | `sudarshan-spring` | Sample App / Spring Boot & JVM | Uptime, CPU, heap/non-heap, threads, RPS & latency by `$uri` variable, GC pauses, HikariCP pool usage & acquire time |
| `sudarshan-keycloak.json` | `sudarshan-keycloak` | Keycloak 26.8.3 IdP | Service status, CPU, heap, live threads, HTTP request rate & latency, Agroal DB pool & leak detections, session expiration task duration |
| `sudarshan-opa.json` | `sudarshan-opa` | Open Policy Agent 1.23.3 | Service status, request rate by code & handler, p50/p95/p99 latency histograms, Go heap live vs goal, goroutines, GC quantiles |
| `sudarshan-data-services.json` | `sudarshan-data` | Data Layer (PostgreSQL & Redis) | Live HikariCP & Agroal pool signals out of the box plus drop-in panels for `postgres_exporter` & `redis_exporter` |
| `sudarshan-observability.json` | `sudarshan-observability` | Prometheus & Grafana Stack | Target up/down counts, scrape duration by job, TSDB head series & samples/sec, Grafana Go heap & alerting metrics |

## Dashboard Preview

![Sudarshan — Platform Overview dashboard in Grafana](/grafana-overview.png)

The pre-provisioned **Sudarshan — Platform Overview** dashboard is the default home dashboard. It surfaces service availability, HTTP golden signals, authorization denials, policy latency, request trends, security decisions, cross-service latency, and scrape target health in a single view.
