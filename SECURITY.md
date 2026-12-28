# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, report suspected vulnerabilities privately to the repository maintainers using GitHub Security Advisories (Private Vulnerability Reporting) or the maintainers' private security contact channel. Include:

- Affected module(s) and version
- Preset and relevant redacted YAML configuration
- Reproduction steps or proof of concept
- Potential security impact and suggested remediation (if known)

Maintainers aim to acknowledge reports within **3 business days** and provide a triage update or remediation plan within **7 business days**.

## Security Architecture Guarantees

- Deny-by-default endpoints, authorization coordination, tenant resolution, and policy outages.
- Asymmetric JWT algorithms only (`RS/PS/ES`); `none` and HMAC are rejected.
- Locked core protections (`enabled`, `oauth2`, `oidc`, `validate-issuer`, `validate-audience`, `cors.enabled`, `enforce-isolation`).
- No custom password hashing or MFA cryptography; delegated strictly to Keycloak.
- Append-only SHA-256 hash-chained audit persistence with secret/token redaction.
- OpenAPI / Swagger UI disabled by default (`enterprise.security.openapi.enabled=false`).

## Dependency & Supply-Chain Scanning

- Every Maven build generates a CycloneDX 1.6 SBOM (`target/bom.xml`, `target/bom.json`).
- Vulnerability scanning runs via:
  ```sh
  NVD_API_KEY=<key> ./mvnw -Psecurity-scan verify
  ```
- Narrowly scoped false-positive suppressions are tracked in [`dependency-check-suppression.xml`](dependency-check-suppression.xml). Real advisories are **never** suppressed; they remain visible until remediated upstream.
- Current open upstream item: `org.webjars:swagger-ui:5.36.0` bundles `DOMPurify@3.4.17` (`CVE-2026-144292`, `CVE-2026-140391`). Mitigated by default since runtime Swagger UI is disabled by default; upgrade `springdoc` / `swagger-ui` once a patched release is published.
