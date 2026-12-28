---
name: sudarshan-verification
description: >-
  Use this skill when verifying changes across Sudarshan: Maven reactor tests,
  Testcontainers ITs, OWASP Dependency-Check scans, live Docker Compose E2E
  stages, k6 load baselines, and VitePress documentation builds.
---

# Sudarshan Verification Playbook

## 1. Maven Build & Tests

```sh
# Fast unit tests + Enforcer + CycloneDX SBOM
./mvnw test

# Full reactor including Testcontainers ITs (Keycloak 26.8.3, Postgres 19, Redis 8.12.2, OPA 1.23.3)
./mvnw clean verify
```

## 2. OWASP Dependency-Check (Never Echo `.env`)

Load `NVD_API_KEY` silently if stored in root `.env`:

```sh
set -a && . ./.env && set +a && ./mvnw -Psecurity-scan -DskipTests -DskipITs verify
```

False positives are narrowly suppressed in `dependency-check-suppression.xml`. Never suppress real vulnerabilities.

## 3. Live Docker Compose E2E & Chaos Drills

```sh
# Run a specific stage: prepare | basic | advanced | enterprise | chaos | load | cleanup | all
python3 scripts/e2e-verify.py --stage basic
python3 scripts/e2e-verify.py --stage cleanup
```

- Always run `--stage cleanup` afterwards to remove ephemeral `docker/.env`, rendered Keycloak realms, `docker/prometheus/bearer_token`, and Compose volumes while keeping root `.env` intact.
- `scripts/load-test.js` executes `k6` load baselines at 10 / 50 / 100 VUs using pre-minted tokens via environment variables.

## 4. Docker Compose Config & Docs Site

```sh
# Validate all three Compose profiles
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile basic config --quiet
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile advanced config --quiet
docker compose -f docker/docker-compose.yml --env-file docker/.env --profile enterprise config --quiet

# Build VitePress docs + Swagger UI assets + dead-link check
cd docs && bun install --frozen-lockfile && bun run build
```

Reference: [`docs/compatibility.md`](../../../docs/compatibility.md).
