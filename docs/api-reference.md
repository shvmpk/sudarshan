# API Reference (OpenAPI 3.1 / Swagger UI)

Explore the complete OpenAPI 3.1 specification for Sudarshan's conditional administrative REST APIs and reference sample application endpoints.

<div style="margin: 12px 0 18px 0; display: flex; gap: 12px; flex-wrap: wrap;">
  <a href="./swagger.html" target="_blank" rel="noopener noreferrer" style="padding: 8px 14px; border-radius: 8px; background: var(--vp-c-brand-1); color: white; text-decoration: none; font-weight: 600;">Open Full-Screen Swagger UI ↗</a>
  <a href="./openapi.yaml" download style="padding: 8px 14px; border-radius: 8px; border: 1px solid var(--vp-c-divider); text-decoration: none; font-weight: 600;">Download openapi.yaml</a>
</div>

::: warning Runtime Security Default
In consuming Spring Boot applications, OpenAPI / Swagger UI stays **disabled by default** (`enterprise.security.openapi.enabled=false`). When enabled in non-production environments, Sudarshan's `SudarshanOpenApiSanitizer` strips internal paths (`/error`, `/internal/**`, `/actuator/**`) and sensitive credential/token schema properties, and the endpoints remain authenticated unless explicitly permitted.
:::

## Interactive Swagger UI

<iframe class="swagger-frame" src="./swagger.html" title="Sudarshan OpenAPI 3.1 Swagger UI" loading="lazy"></iframe>

## API Surface Summary

| Group | Base Path | Activation Property |
| --- | --- | --- |
| Sample Public & Identity | `/api/public/info`, `/api/me` | Always active in `security-example-app` |
| Sample Business | `/api/business/**` | `advanced` / `enterprise` profile (`mfa-protected` in `enterprise` only) |
| Identity Users | `/api/admin/identity/users/**` | `enterprise.security.identity-management.enabled=true` |
| Identity Roles | `/api/admin/identity/roles/**` | `enterprise.security.identity-management.enabled=true` |
| Identity Groups | `/api/admin/identity/groups/**` | `enterprise.security.identity-management.enabled=true` |
| Dynamic Policies | `/api/admin/policies/**` | `enterprise.security.policy.enabled=true` |
| Tenants | `/api/admin/tenants/**` | `enterprise.security.multitenancy.enabled=true` |
| Audit | `/api/admin/audit/**` | `enterprise.security.audit.enabled=true` |

Every error response uses the safe, standardized `ApiErrorResponse` schema (`timestamp`, `status`, `error`, `message`, `path`, `correlationId`) with zero stack traces, exception class names, or credential values.
