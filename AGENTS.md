# AGENTS.md

Instructions for AI coding agents working in the Sudarshan repository.

## Project Skills

Load the relevant workspace skill in `.agents/skills/` before modifying architecture, properties, observability, or running verification:

- `.agents/skills/sudarshan-architecture/SKILL.md` — module DAG, conditional auto-configuration, SPI extension rules, and anti-patterns.
- `.agents/skills/sudarshan-security-config/SKILL.md` — preset precedence, typed `@ConfigurationProperties`, locked core protections, and R1–R22 startup validation.
- `.agents/skills/sudarshan-observability/SKILL.md` — non-PII Micrometer metrics, OpenTelemetry tracing tag allowlist, Prometheus scrapes, and modular Grafana dashboards.
- `.agents/skills/sudarshan-verification/SKILL.md` — Maven reactor tests, OWASP `-Psecurity-scan`, `scripts/e2e-verify.py`, `scripts/load-test.js`, and VitePress docs build.

## Local Planning Artifacts

If gitignored `docs/Overview.md` or `docs/Development-Plan.md` are present in the local workspace, treat `docs/Overview.md` as authoritative requirements and keep both files gitignored. Do not force-add or delete them unless the user explicitly asks.

## Engineering Rules

- **Module boundaries:** Optional modules (`security-authorization`, `security-abac`, `security-policy`, `security-multitenancy`, `security-audit`) depend **only** on `security-core` among Sudarshan modules. No circular dependencies or core-to-optional dependencies.
- **Conditional activation:** Use `@ConditionalOnProperty` + `@ConditionalOnClass(name = ...)` and `@ConditionalOnMissingBean` defaults — never scattered runtime `if (featureEnabled)` checks in business code.
- **Auto-config ordering:** Keep consuming `@SpringBootApplication` classes outside `com.shvmpk.sudarshan` (the sample app lives in `com.shvmpk.sudarshan.example`).
- **Secure defaults:** Never weaken authentication, authorization, tenant isolation, CORS, audit integrity, or negative security tests to make builds pass.
- **No hardcoded values or leaks:** Never hardcode credentials, secrets, roles, permissions, tenant IDs, realm names, client IDs, or IdP URLs in framework modules. Never log or print tokens, passwords, client secrets, `NVD_API_KEY`, or `.env` contents.
- **Banned dependencies:** No Lombok, MapStruct, H2, Spring Cloud, JJWT, OPA Java client, deprecated Keycloak adapters, or production-scope `keycloak-admin-client`.
- **Single starter:** `security-example-app` consumes only `security-spring-boot-starter` for security and must not duplicate `SecurityFilterChain`, `@EnableWebSecurity`, or `JwtDecoder`.

## Verification

- Run focused tests for changed modules and `./mvnw verify` for cross-module changes.
- Run `cd docs && bun run build` when modifying documentation or `docs/public/openapi.yaml`.
- Validate Grafana JSONs and `docker compose config --quiet` when changing `docker/` assets.
- Use runtime/test evidence instead of assumptions. Add negative security tests for new security behavior.

## Git Hygiene

- Do not commit unless explicitly requested by the user.
- Never commit `.env`, `docker/.env`, rendered Keycloak realms, `docker/prometheus/bearer_token`, `target/`, `docs/node_modules/`, `docs/.vitepress/dist/`, or `docs/Overview.md` / `docs/Development-Plan.md`.
