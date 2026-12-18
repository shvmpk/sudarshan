# Sudarshan Version and Compatibility Matrix

- **Task:** T1.1 — Verify stack compatibility and pin the dependency baseline.
- **Verified:** 2026-12-18.
- **Status:** Passed. The finalized dependency and container baselines in the local implementation plan (§3) were confirmed by a minimal compatibility spike without any version changes. No conflict required an explicit version decision.
- **Scope:** Tracked compatibility evidence only. T1.1 does not add production feature code, the multi-module reactor, the sample application, or Docker Compose configuration.

## Verification Environment

| Component | Version / detail |
| --- | --- |
| Java | Eclipse Temurin `21.0.13+9` (LTS), 64-bit |
| Maven | Apache Maven `3.10.2` via `./mvnw` |
| Spring Boot | `4.2.1` |
| Docker | Client and server `29.8.2` |
| Host platform | macOS `27.3`, `aarch64`/`arm64` |

The compatibility spike was a throwaway project outside the repository (no tracked production code). It used `spring-boot-starter-parent:4.2.1` and the Spring Boot BOM exactly as a future Sudarshan module will.

## Fixed Platform Baseline

Java `21` and Spring Boot `4.2.1` remain fixed. No version was downgraded or substituted.

## Finalized Dependency Baseline

Versions below are the exact versions resolved by Maven in the spike (`dependency:tree`) and/or confirmed in the Spring Boot `4.2.1` dependency BOM and Maven Central project metadata.

### Spring Boot BOM-Managed Dependencies

| Dependency | Resolved version | Scope / evidence |
| --- | --- | --- |
| Spring Framework | `7.1.1` | Compile (`spring-core`) |
| Spring Security | `7.2.1` | Compile (`spring-security-core`, OAuth2 resource server/client, OAuth2 JOSE) |
| Hibernate ORM | `7.4.18.Final` | Compile (`hibernate-core`) |
| Flyway | `12.11.0` | Compile (`flyway-core`, `flyway-database-postgresql`) |
| PostgreSQL JDBC Driver | `42.7.15` | Runtime |
| Lettuce | `7.8.0.RELEASE` | Compile via Spring Data Redis |
| Jackson | `3.1.9` | Compile (`tools.jackson` core/databind/YAML); Boot 4 default stack |
| Micrometer | `1.18.1` | Compile (`micrometer-core`, `micrometer-registry-prometheus`) |
| Micrometer Tracing | `1.8.1` | Compile/runtime (`micrometer-tracing`, OpenTelemetry bridge) |
| OpenTelemetry | `1.68.0` | Compile (`opentelemetry-sdk` and SDK modules) |
| Testcontainers | `2.0.5` | Test (`testcontainers-junit-jupiter`, `testcontainers-postgresql`) |
| JUnit Jupiter | `6.1.3` | Test (`junit-jupiter`, API/engine/params) |
| Mockito | `5.24.0` | Test (`mockito-core`) |
| Awaitility | `4.3.0` | Test |
| Spring Boot Maven plugin | `4.2.1` | Build (`repackage` executed) |
| Maven Compiler plugin | `3.16.0` | Build (`compile`, `testCompile` executed) |
| Maven Surefire / Failsafe plugins | `3.6.1` | Build (Surefire tests executed; Failsafe lifecycle smoke-tested) |
| Maven Enforcer plugin | `3.6.3` | Build (rules executed and passed) |
| Maven Invoker plugin | `3.10.1` | Build (goal resolution/help verified) |
| CycloneDX Maven plugin | `2.9.3` | Build (aggregate SBOM generated) |

Notes from the resolved test classpath:

- `testcontainers-keycloak:4.4.1` brings a test-scope transitive `org.keycloak:keycloak-admin-client:26.0.13` (and `keycloak-client-common-synced:26.0.13`). This matches the approved baseline exception: test scope only, never a production dependency.
- The same test dependency brings test-scope Jackson 2 `2.21.9` artifacts. Boot 4's application stack resolves Jackson 3 `3.1.9`; Jackson 2 is present only in test scope through the Keycloak test helper.
- Nimbus JOSE (`com.nimbusds:nimbus-jose-jwt:10.9.1`) is transitive through Spring Security OAuth2 JOSE. It is not a direct project dependency.
- No Lombok, MapStruct, H2, Spring Cloud, JJWT, deprecated Keycloak adapter, or production Keycloak Admin Client dependency was resolved.

### Explicitly Pinned Dependencies and Plugins

| Dependency / plugin | Version | Evidence |
| --- | --- | --- |
| `org.springdoc:springdoc-openapi-starter-webmvc-ui` | `3.3.0` | Resolved and exercised at runtime with Boot `4.2.1` |
| `com.github.dasniko:testcontainers-keycloak` | `4.4.1` | Test scope only; Keycloak `26.8.3` passed explicitly and exercised |
| JaCoCo Maven plugin | `0.8.16` | `prepare-agent test` succeeded |
| OWASP Dependency-Check Maven plugin | `13.1.0` | Plugin resolved; `help` goal succeeded |

The `springdoc-openapi:3.3.0` parent POM is built against Spring Boot `4.2.0`; runtime verification on Sudarshan's fixed Boot `4.2.1` passed.

### Spring Boot Starters and Libraries Exercised

The spike resolved and exercised these Boot 4.2.1 artifacts:

- `spring-boot-starter-webmvc`
- `spring-boot-starter-security`
- `spring-boot-starter-security-oauth2-resource-server`
- `spring-boot-starter-security-oauth2-client`
- `spring-boot-starter-restclient`
- `spring-boot-starter-data-jpa`
- `spring-boot-starter-flyway`
- `spring-boot-starter-data-redis`
- `spring-boot-starter-actuator`
- `spring-boot-starter-opentelemetry`
- `io.micrometer:micrometer-registry-prometheus`
- `spring-boot-starter-webmvc-test`
- `spring-boot-starter-security-test`

Boot 4's built-in structured log formatter support was also inspected in `spring-boot-4.2.1.jar`: ECS, GELF, and Logstash formatter classes are present for Logback/Log4j2, and `logging.structured.format.console` / `logging.structured.format.file` exist in the configuration metadata. Runtime structured-logging configuration remains T7.2 work.

## Finalized Container Image Baseline

All seven images were present and inspected locally as `linux/arm64`; the tags remain the pinned multi-architecture baseline in the implementation plan.

| Role | Finalized image | Verification evidence |
| --- | --- | --- |
| Keycloak | `quay.io/keycloak/keycloak:26.8.3` | Started with Testcontainers; OIDC discovery, `admin-cli` token acquisition, and Admin REST `/admin/realms` succeeded |
| PostgreSQL | `postgres:19-alpine3.25` | Started with `testcontainers-postgresql:2.0.5`; JDBC, Hibernate validation, and Flyway migration succeeded |
| Redis | `redis:8.12.2-alpine` | Started with plain Testcontainers `GenericContainer`; Spring Data Redis `PING` returned `PONG` |
| OPA | `openpolicyagent/opa:1.23.3-static` | Started with Testcontainers without a shell; HTTP `/health` returned success; policy write/evaluation through Spring `RestClient` returned expected allow/deny |
| Prometheus | `prom/prometheus:v3.17.0-busybox` | Direct container smoke test; `/-/healthy` returned `Prometheus Server is Healthy.` |
| Grafana | `grafana/grafana:13.4.0-slim` | Direct container smoke test; `/api/health` returned database `ok`, version `13.4.0` |
| Ryuk (test infrastructure only) | `testcontainers/ryuk:0.14.0` | Started automatically by Testcontainers `2.0.5`; containers were cleaned up on test completion |

## Compatibility Spike Scenarios and Results

### Spring Application Stack

`SpringStackCompatibilityTest` (Boot context, random port) used the finalized stack with:

- Testcontainers PostgreSQL and Redis containers (explicit image tags, not defaults).
- Flyway migration `V1__spike_check.sql` and Hibernate `ddl-auto=validate`.
- Spring Data Redis and a Lettuce connection.
- Micrometer Prometheus registry and Actuator.
- Spring Boot OpenTelemetry starter with OTLP export disabled for the isolated test.

Verified results:

- Context started successfully.
- Flyway reported 1 validated and applied migration; `spike_check` was queryable.
- Hibernate `EntityManagerFactory` and `JdbcTemplate` were available; `select 1` returned `1`.
- Redis connection `ping()` returned `PONG`.
- `MeterRegistry` bean was `PrometheusMeterRegistry`; `GET /actuator/prometheus` returned `200` and contained JVM metrics.
- Micrometer `Tracer` bean was present.
- `GET /v3/api-docs` returned `200` and contained the spike endpoint path `/ping`.
- Required API classes loaded: `JwtDecoder`, `OAuth2AuthorizedClientManager`, `RestClient`, `Flyway`, PostgreSQL `Driver`, Hibernate `SessionFactory`, and SpringDoc configuration properties.
- The spike used a test-only security filter chain allowing its probe endpoint; no project security defaults or production code were changed.

### Containers and Integration APIs

`ContainerCompatibilityTest` verified:

- **Keycloak `26.8.3` with `testcontainers-keycloak:4.4.1`:** container started using an explicit image tag (avoiding the helper's default `26.8.2`); `GET` on the `master` realm OIDC discovery document returned the expected issuer; the token endpoint returned an access token for `admin-cli`; `GET /admin/realms` with the bearer token returned the `master` realm. This also confirms the test-scope transitive Keycloak Admin Client compatibility.
- **OPA `1.23.3-static`:** container started with `opa run --server`; the static image required no shell commands; `GET /health` succeeded; `PUT /v1/policies/spike` accepted a policy; `POST /v1/data/spike/allow` returned `{"result":true}` for the allowed input and `{"result":false}` for the denied input through Spring `RestClient`. No OPA Java client or new dependency was introduced.
- **Ryuk `0.14.0`:** Testcontainers started the resource reaper for the test suite and cleaned up containers.

### Test Run

- Test classes: 2
- Tests run: 3, failures: 0, errors: 0, skipped: 0
- Build result: `BUILD SUCCESS`

### Build and Quality Plugins

| Verification | Result |
| --- | --- |
| `dependency:tree` and `test-compile` | `BUILD SUCCESS`; all baseline versions resolved |
| Full spike `test` | `BUILD SUCCESS`; 3/3 tests passed |
| `package -DskipTests` with `spring-boot-maven-plugin:4.2.1` | `BUILD SUCCESS`; executable Boot jar repackaged |
| Maven Enforcer `3.6.3` rules (`requireJavaVersion [21,22)`, `requireMavenVersion [3.9,)`) | Both rules passed |
| JaCoCo `0.8.16:prepare-agent` + tests | `BUILD SUCCESS` |
| Failsafe `3.6.1:integration-test` + `verify` | `BUILD SUCCESS` (no IT classes in spike) |
| Invoker `3.10.1:help` | Goal resolved; `BUILD SUCCESS` |
| CycloneDX `2.9.3:makeAggregateBom` | Generated `target/bom.xml` and `target/bom.json`; `BUILD SUCCESS` |
| OWASP Dependency-Check `13.1.0:help` | Plugin resolved; `BUILD SUCCESS` |

### Official Source References

- Spring Boot `4.2.1` dependency BOM (Maven Central): <https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/4.2.1/spring-boot-dependencies-4.2.1.pom>
- Spring Boot `4.2.1` reference documentation: <https://docs.spring.io/spring-boot/4.2.1/>
- `springdoc-openapi:3.3.0` parent/metadata (Maven Central): <https://repo1.maven.org/maven2/org/springdoc/springdoc-openapi/3.3.0/springdoc-openapi-3.3.0.pom>
- `testcontainers-keycloak:4.4.1` metadata (Maven Central): <https://repo1.maven.org/maven2/com/github/dasniko/testcontainers-keycloak/4.4.1/testcontainers-keycloak-4.4.1.pom>
- Artifact/plugin availability checks against Maven Central for JaCoCo `0.8.16`, OWASP Dependency-Check `13.1.0`, Testcontainers `2.0.5` modules, and `testcontainers-keycloak:4.4.1` all returned HTTP `200`.
- Boot `4.2.1` jar/configuration metadata inspected locally for structured-logging formatter support and configuration keys.

## Notes, Risks, and Deferred Checks

1. **Flyway PostgreSQL 19 warning:** Flyway `12.11.0` logs a warning that PostgreSQL `19.0` is newer than its latest verified version (`18`). The migration and Hibernate validation completed successfully. No version change is made; this is a documented upstream verification gap to watch during persistence work.
2. **Keycloak test helper default:** `testcontainers-keycloak:4.4.1` defaults to Keycloak `26.8.2`; all Sudarshan tests must keep passing `26.8.3` explicitly. The baseline is unchanged.
3. **Test-only transitive libraries:** The approved test-scope `keycloak-admin-client:26.0.13` and legacy Jackson 2 test artifacts stay confined to test scope. Production Keycloak Admin calls will use Spring `RestClient` as planned.
4. **OPA static image:** `openpolicyagent/opa:1.23.3-static` has no shell or HTTP CLI tools. Health probes must use HTTP from the host/Testcontainers or Compose `service_started`; no in-container shell healthcheck is valid.
5. **springdoc patch alignment:** `springdoc-openapi:3.3.0` is built against Boot `4.2.0`; its runtime use with Boot `4.2.1` was verified. OpenAPI/Swagger endpoint security remains T2.3 work.
6. **Tracing export:** Micrometer Tracing/OpenTelemetry wiring and `Tracer` bean creation were verified. Sending spans to a real OTLP collector and exporter-outage behavior are deferred to T7.5/T9.2.
7. **Prometheus/Grafana application integration:** Both pinned images start and report healthy; Actuator's Prometheus endpoint was verified in the Boot test. Compose wiring and scrape/dashboard configuration are deferred to T8.5/T9.2.
8. **Vulnerability gate:** Plugin resolution and SBOM generation passed; the full NVD-backed dependency vulnerability scan remains the T9.3 gate.
9. **Platform breadth:** Local execution was on `linux/arm64`; the baseline images were selected as pinned multi-architecture tags in the implementation plan. CI should exercise `amd64` during final verification.

## T1.1 Conclusion

All acceptance areas—Java 21, Spring Boot 4.2.1, Spring Security OAuth2/OIDC, Keycloak server/admin APIs, JPA/Flyway/PostgreSQL, Redis/Lettuce, springdoc/OpenAPI, Micrometer/Micrometer Tracing/OpenTelemetry, Testcontainers, and build/security plugins—passed the minimal compatibility spike using the finalized versions and container tags. The baseline is confirmed with no substitutions and no open compatibility blocker.
