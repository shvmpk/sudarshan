## Summary

<!-- What problem does this change solve, and why is it needed? -->

## Testing

<!-- Commands run, test cases added, and any environment-specific evidence. -->

## Checklist

- [ ] `./mvnw clean verify` passes (Spring Java Format validation, Enforcer rules, unit tests, integration tests)
- [ ] `cd docs && bun run build` passes when documentation, OpenAPI, or VitePress assets change
- [ ] Tests added or updated, including negative security cases for new security behavior
- [ ] OpenAPI (`docs/public/openapi.yaml`), configuration docs, and Grafana dashboards updated when endpoints, properties, or metrics change
- [ ] No secrets, `.env` files, generated artifacts, or local planning files are staged
- [ ] For fork-based PRs: **Allow edits and access to secrets by maintainers** is enabled (recommended, not required)
