---
name: sudarshan-security-config
description: >-
  Use this skill when adding, modifying, or validating enterprise.security.*
  YAML properties, presets (basic, advanced, enterprise), startup validation
  rules (R1-R22), or configuration documentation in Sudarshan.
---

# Sudarshan Configuration & Preset Workflow

## Core Rules

1. **Precedence:** explicit property > preset default > framework default.
2. **Locked core protections (never disableable):**
   - `enterprise.security.enabled`
   - `enterprise.security.authentication.oauth2.enabled`
   - `enterprise.security.authentication.oidc.enabled`
   - `enterprise.security.jwt.validate-issuer`
   - `enterprise.security.jwt.validate-audience`
   - `enterprise.security.cors.enabled`
   - `enterprise.security.multitenancy.enforce-isolation`
3. **Secret hygiene:** never include passwords, secrets, tokens, or raw rejected values in `toString()`, logs, or validation failure messages.
4. **Disabled-feature silence:** a disabled feature must never require inactive fields or initialize beans, filters, controllers, repositories, listeners, migrations, meters, health indicators, or external connections.

## Adding a New Property

1. Add the typed field and getter/setter (plus redacted `toString()` summary) in the owning `@ConfigurationProperties` class under `security-spring-boot-autoconfigure/.../config/`.
2. Assign any required validation constraint to the feature's validation group (`ValidationGroups.*`) with a sanitized message constant in `ValidationMessages`.
3. If controlled by presets, update `PresetDefaultsEnvironmentPostProcessor` (defaults for flags only — never secrets, URLs, or storage choices).
4. Add or update cross-property / missing-module rules in `SudarshanConfigurationValidator`.
5. Update [`docs/configuration.md`](../../../docs/configuration.md) so the property table matches `META-INF/spring-configuration-metadata.json`.

## Verification

```sh
./mvnw -pl security-spring-boot-autoconfigure -am \
  -Dtest=ConfigurationBindingTest,ConfigurationMetadataTest,ConfigurationRedactionTest,ConfigurationReferenceTest,SudarshanConfigurationValidatorTest,PresetDefaultsEnvironmentPostProcessorTest \
  test
```
