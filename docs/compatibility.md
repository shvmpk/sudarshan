# Compatibility & Verification Matrix

Verified platform, dependency, container, end-to-end runtime, load baseline, and dependency security summary for Sudarshan `1.0.0`.

## Platform Baseline

| Component | Version |
| --- | --- |
| Java | Eclipse Temurin `21` (LTS), 64-bit |
| Maven | Apache Maven `3.9+` (`3.10.2` via `./mvnw`) |
| Spring Boot | `4.2.1` |
| Spring Framework | `7.1.1` |
| Spring Security | `7.2.1` |
| Hibernate ORM | `7.4.18.Final` |
| Flyway | `12.11.0` |
| PostgreSQL JDBC Driver | `42.7.15` |
| Lettuce (Spring Data Redis) | `7.8.0.RELEASE` |
| Jackson | `3.1.9` (`tools.jackson`) |
| Micrometer | `1.18.1` |
| Micrometer Tracing | `1.8.1` |
| OpenTelemetry | `1.68.0` |
| `springdoc-openapi-starter-webmvc-ui` | `3.3.0` |
| Testcontainers | `2.0.5` |
| `testcontainers-keycloak` (test scope only) | `4.4.1` |
| JUnit Jupiter / Mockito / Awaitility | `6.1.3` / `5.24.0` / `4.3.0` |
| JaCoCo / Enforcer / CycloneDX / OWASP DC | `0.8.16` / `3.6.3` / `2.9.3` / `13.1.0` |

### Dependency Notes

- Nimbus JOSE (`com.nimbusds:nimbus-jose-jwt`) is used transitively via Spring Security OAuth2 JOSE (never declared directly).
- `keycloak-admin-client` is strictly test-scope only via `testcontainers-keycloak`; production Keycloak Admin calls use Spring `RestClient`.
- Zero Lombok, MapStruct, H2, Spring Cloud, JJWT, OPA Java client, or deprecated Keycloak adapters exist on the classpath.
- Flyway `12.11.0` logs a benign notice that PostgreSQL `19.0` is newer than its latest verified version (`18`); all migrations and Hibernate schema validations pass.

## Pinned Container Image Baseline

| Role | Image |
| --- | --- |
| Identity Provider | `quay.io/keycloak/keycloak:26.8.3` |
| Database | `postgres:19-alpine3.25` (mount `/var/lib/postgresql`) |
| Cache / Pub/Sub | `redis:8.12.2-alpine` |
| Policy Engine | `openpolicyagent/opa:1.23.3-static` (shell-less; probe `/health` externally) |
| Metrics | `prom/prometheus:v3.17.0-busybox` |
| Dashboards | `grafana/grafana:13.4.0-slim` |
| Testcontainers Reaper | `testcontainers/ryuk:0.14.0` |

## Automated & End-to-End Verification Results

Verified on macOS Apple Silicon (`arm64`/`aarch64`) with Docker Compose and Testcontainers.

| Suite | Result | Details |
| --- | --- | --- |
| Maven Reactor (`./mvnw verify`) | **PASS** | 14/14 projects, **507/507** Surefire tests, **24/24** executed Failsafe ITs (1 profile-gated skip: `ComposeSmokeIT`), 9/9 Enforcer rules, CycloneDX 1.6 SBOM (188 components) |
| Compose `basic` (`scripts/e2e-verify.py`) | **81/81** | Keycloak + app only, strict issuer matching, PKCE & service-account JWTs, full negative JWT matrix (`tampered`, `alg=none`, `HS256`, ID token, wrong `aud`, wrong `iss`, expired past 30 s skew, missing `sub`), CORS, headers, disabled endpoints `404` |
| Compose `advanced` | **78/78** | PostgreSQL 19, audit-only Flyway history, RBAC / nested `/FINANCE/PAYROLL` group / permission / ownership, Keycloak Identity Admin CRUD + `403`/`400`, async hash-chained audit (`intact: true`) + redaction + CSV/JSONL export, authenticated Prometheus with zero PII |
| Compose `enterprise` (`POLICY_PROVIDER=internal`) | **95/95** | 3 isolated Flyway history tables, multi-tenancy & `X-Tenant-Id` spoofing denial, platform-admin SPI, RFC 9470 `401 MFA_REQUIRED` step-up vs `200`, policy create/simulate/test/version/activate/invalidate/rollback, Prometheus `UP`, Grafana datasource `OK`, OTLP spans exported with zero leaks |
| Compose `enterprise` (`POLICY_PROVIDER=opa`) + chaos | **49/49** | OPA Rego allow/deny, restart persistence (`92/92` audit rows & tenants), OPA down fails closed (`403`) & recovers, Redis down fails closed (`403`, zero bypass) & recovers, refresh rotation reuse (`400`) & logout (`204`/`400`), SQL `UPDATE` tamper caught at exact `brokenEventId`, zero secret/stack-trace leaks |
| `k6` Load Baseline (`scripts/load-test.js`) | **16/16** | 15 runs (5 scenarios × 10 / 50 / 100 VUs, **0.00%** error rate) |

### Load Baseline Highlights (10 s Constant VUs, `enterprise` + `opa`)

| Scenario | VUs | RPS | p50 (ms) | p95 (ms) | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `public` (`/api/public/info`) | 100 | 49,274.6 | 1.85 | 3.30 | 0.00% |
| `me` (`/api/me`, JWT) | 100 | 17,889.6 | 3.08 | 18.39 | 0.00% |
| `rbac` (reports + finance + export) | 100 | 11,640.7 | 4.70 | 23.47 | 0.00% |
| `policy` (OPA + Redis cached) | 100 | 11,913.1 | 4.63 | 22.96 | 0.00% |
| `tenant_audit` (tenant reads + audit query) | 100 | 9,898.4 | 6.85 | 29.36 | 0.00% |

## Dependency Security (OWASP Dependency-Check)

Scanned 107 runtime/compile dependencies against 454,439 NVD records (`./mvnw -Psecurity-scan verify`, `failBuildOnCVSS=7`, `skipTestScope=true`). Narrowly scoped false-positive suppressions live in `dependency-check-suppression.xml`:

| Artifact | Advisory | Status |
| --- | --- | --- |
| `com.shvmpk.sudarshan:security-keycloak` | `CVE-2014-3651`, `CVE-2014-3709`, `CVE-2017-12161` | **Suppressed false positive** (CPE mismatch vs Red Hat Keycloak server `1.0.0`) |
| `io.opentelemetry:opentelemetry-*:1.68.0` | `CVE-2026-54285` | **Suppressed false positive** (JS `opentelemetry-js` advisory, not Java) |
| `org.webjars:swagger-ui:5.36.0` (`DOMPurify@3.4.17`) | `CVE-2026-144292` (high), `CVE-2026-140391` (medium) | **Open upstream advisory (unsuppressed).** Still bundled in `springdoc-openapi:3.3.1` and `swagger-ui-dist:5.36.0`. Mitigated by default because `enterprise.security.openapi.enabled=false`. |

## Pending External / CI Coverage

- **Native `amd64` CI execution** — workflow defined in `.github/workflows/ci.yml` for GitHub Actions `ubuntu-latest` (`amd64`).
- **External identity broker round-trip** — test against a dedicated external/mock OIDC or SAML IdP when enabled in your deployment.
