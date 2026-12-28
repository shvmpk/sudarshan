# Contributing to Sudarshan

Thank you for contributing to Sudarshan! This repository follows strict security, modularity, and quality standards.

## Prerequisites

- **Java 21 (LTS)** — Eclipse Temurin recommended
- **Apache Maven 3.9+** (use the bundled `./mvnw`)
- **Docker** (for Testcontainers integration tests and Compose verification)
- **Bun 1.3+** (only when editing the VitePress documentation site under `docs/`)

## Development Setup

```sh
git clone <repository-url>
cd sudarshan
./mvnw clean verify
```

To preview documentation changes:

```sh
cd docs
bun install
bun run dev
```

## Architecture & Security Standards

1. **Module boundaries:** Optional modules (`security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, `security-audit`) may depend **only** on `security-core` among Sudarshan modules. Zero circular dependencies are permitted.
2. **Conditional auto-configuration:** Activate features strictly with `@ConditionalOnProperty` + `@ConditionalOnClass(name = ...)` and provide `@ConditionalOnMissingBean` defaults. Do not scatter runtime `if (featureEnabled)` checks across business code.
3. **Secure by default:** Never weaken authentication, authorization, tenant isolation, CORS, audit integrity, or negative security tests.
4. **Zero hardcoded secrets or domain identifiers:** Never hardcode credentials, tokens, client secrets, roles, permissions, tenant IDs, realm names, client IDs, or IdP URLs in framework modules.
5. **No banned dependencies:** Enforcer prohibits Lombok, MapStruct, H2, Spring Cloud, JJWT, OPA Java clients, deprecated Keycloak adapters, and production-scope `keycloak-admin-client`.
6. **Sample app purity:** `security-example-app` consumes only `security-spring-boot-starter` for security and must stay in its own package (`com.shvmpk.sudarshan.example`).
7. **Zero PII telemetry:** Metric labels and tracing span tags must stay strictly low-cardinality and non-PII.

## Pull Request Workflow

1. Create a focused feature or fix branch from `main`.
2. Add or update unit tests, negative security cases, and integration tests covering your change.
3. Keep OpenAPI (`docs/public/openapi.yaml`), configuration docs (`docs/configuration.md`), and Grafana dashboards (`docker/grafana/dashboards/`) synchronized whenever endpoints, properties, or metrics change.
4. Format Java sources with Spring Java Format before committing (CI enforces it):
   ```sh
   ./mvnw spring-javaformat:apply
   ```
5. Run verification before opening a PR:
   ```sh
   ./mvnw clean verify
   cd docs && bun run build
   ```
6. Ensure no secrets, `.env` files, build output, or local planning artifacts are staged.
7. For fork-based PRs, enable **Allow edits and access to secrets by maintainers** if you are comfortable granting maintainers push access to your branch; this is recommended but not required.
8. Write clear, atomic commits explaining *why* a change is needed.

## Reporting Bugs & Security Issues

- For non-security bugs and feature proposals, open a GitHub issue with reproduction steps, preset configuration (redacted), and Java/Boot/Docker versions.
- For security vulnerabilities, follow [`SECURITY.md`](SECURITY.md) — **do not** open a public issue.
