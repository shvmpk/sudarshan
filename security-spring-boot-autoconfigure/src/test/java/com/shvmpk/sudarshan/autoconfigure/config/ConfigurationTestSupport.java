package com.shvmpk.sudarshan.autoconfigure.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Assertions;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Shared fixtures for configuration tests.
 */
public final class ConfigurationTestSupport {

	public static final List<Class<?>> ALL_PROPERTIES_CLASSES = List.of(
			SudarshanSecurityProperties.class,
			ProviderProperties.class,
			KeycloakProperties.class,
			KeycloakAdminProperties.class,
			JwtProperties.class,
			OAuth2Properties.class,
			OidcProperties.class,
			SsoProperties.class,
			FederationProperties.class,
			CorsProperties.class,
			ApiProperties.class,
			OpenApiProperties.class,
			AuthorizationProperties.class,
			RbacProperties.class,
			GroupsProperties.class,
			PermissionsProperties.class,
			AnnotationsProperties.class,
			AbacProperties.class,
			IdentityManagementProperties.class,
			AuditProperties.class,
			MetricsProperties.class,
			TracingProperties.class,
			MfaProperties.class,
			PolicyProperties.class,
			MultitenancyProperties.class,
			OpaIntegrationProperties.class,
			RedisIntegrationProperties.class);

	private ConfigurationTestSupport() {
	}

	@EnableConfigurationProperties({
			SudarshanSecurityProperties.class,
			ProviderProperties.class,
			KeycloakProperties.class,
			KeycloakAdminProperties.class,
			JwtProperties.class,
			OAuth2Properties.class,
			OidcProperties.class,
			SsoProperties.class,
			FederationProperties.class,
			CorsProperties.class,
			ApiProperties.class,
			OpenApiProperties.class,
			AuthorizationProperties.class,
			RbacProperties.class,
			GroupsProperties.class,
			PermissionsProperties.class,
			AnnotationsProperties.class,
			AbacProperties.class,
			IdentityManagementProperties.class,
			AuditProperties.class,
			MetricsProperties.class,
			TracingProperties.class,
			MfaProperties.class,
			PolicyProperties.class,
			MultitenancyProperties.class,
			OpaIntegrationProperties.class,
			RedisIntegrationProperties.class })
	public static class AllPropertiesConfiguration {
	}

	static Map<String, Object> allPropertyValues() {
		Map<String, Object> values = new LinkedHashMap<>();
		values.put("enterprise.security.enabled", true);
		values.put("enterprise.security.preset", "advanced");
		values.put("enterprise.security.provider.type", "keycloak");
		values.put("enterprise.security.keycloak.server-url", "https://keycloak.example.test");
		values.put("enterprise.security.keycloak.realm", "customer-realm");
		values.put("enterprise.security.keycloak.client-id", "customer-api");
		values.put("enterprise.security.keycloak.issuer-uri",
				"https://keycloak.example.test/realms/customer-realm");
		values.put("enterprise.security.keycloak.clients[0].realm", "partner-realm");
		values.put("enterprise.security.keycloak.clients[0].client-id", "partner-api");
		values.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/partner-realm");
		values.put("enterprise.security.keycloak.clients[0].jwk-set-uri",
				"https://keycloak.example.test/realms/partner-realm/protocol/openid-connect/certs");
		values.put("enterprise.security.keycloak.clients[0].audiences[0]", "partner-api");
		values.put("enterprise.security.keycloak.admin.base-url", "https://keycloak.example.test/admin");
		values.put("enterprise.security.keycloak.admin.client-id", "sudarshan-admin");
		values.put("enterprise.security.keycloak.admin.client-secret", "admin-secret-value");
		values.put("enterprise.security.jwt.validate-issuer", true);
		values.put("enterprise.security.jwt.validate-audience", true);
		values.put("enterprise.security.jwt.allowed-algorithms[0]", "RS256");
		values.put("enterprise.security.jwt.allowed-algorithms[1]", "ES256");
		values.put("enterprise.security.jwt.jwk-set-uri",
				"https://keycloak.example.test/realms/customer-realm/protocol/openid-connect/certs");
		values.put("enterprise.security.jwt.clock-skew", "45s");
		values.put("enterprise.security.jwt.required-claims[0]", "sub");
		values.put("enterprise.security.jwt.required-claims[1]", "exp");
		values.put("enterprise.security.jwt.required-claims[2]", "azp");
		values.put("enterprise.security.jwt.allowed-token-types[0]", "JWT");
		values.put("enterprise.security.jwt.allowed-token-types[1]", "at+jwt");
		values.put("enterprise.security.jwt.token-type", "Bearer");
		values.put("enterprise.security.jwt.audiences[0]", "customer-api");
		values.put("enterprise.security.authentication.oauth2.enabled", true);
		values.put("enterprise.security.authentication.oidc.enabled", true);
		values.put("enterprise.security.authentication.sso.enabled", true);
		values.put("enterprise.security.authentication.federation.enabled", true);
		values.put("enterprise.security.cors.enabled", true);
		values.put("enterprise.security.cors.allowed-origins[0]", "https://app.example.test");
		values.put("enterprise.security.cors.allowed-origins[1]", "https://admin.example.test:8443");
		values.put("enterprise.security.cors.allow-credentials", true);
		values.put("enterprise.security.api.public-paths[0]", "/public/health");
		values.put("enterprise.security.api.csrf-mode", "cookie-session");
		values.put("enterprise.security.openapi.enabled", true);
		values.put("enterprise.security.authorization.enabled", true);
		values.put("enterprise.security.authorization.rbac.enabled", true);
		values.put("enterprise.security.authorization.groups.enabled", true);
		values.put("enterprise.security.authorization.permissions.enabled", true);
		values.put("enterprise.security.authorization.annotations.enabled", true);
		values.put("enterprise.security.authorization.abac.enabled", true);
		values.put("enterprise.security.identity-management.enabled", true);
		values.put("enterprise.security.audit.enabled", true);
		values.put("enterprise.security.audit.persistent", true);
		values.put("enterprise.security.audit.async", true);
		values.put("enterprise.security.observability.metrics.enabled", true);
		values.put("enterprise.security.observability.tracing.enabled", true);
		values.put("enterprise.security.mfa.enabled", true);
		values.put("enterprise.security.policy.enabled", true);
		values.put("enterprise.security.policy.provider", "opa");
		values.put("enterprise.security.policy.storage", "jpa");
		values.put("enterprise.security.multitenancy.enabled", true);
		values.put("enterprise.security.multitenancy.strategy", "token-claims");
		values.put("enterprise.security.multitenancy.isolation", "schema-per-tenant");
		values.put("enterprise.security.multitenancy.enforce-isolation", true);
		values.put("enterprise.security.multitenancy.claim-name", "tenant_id");
		values.put("enterprise.security.multitenancy.header-name", "X-Tenant-Id");
		values.put("enterprise.security.multitenancy.base-domain", "example.test");
		values.put("enterprise.security.integrations.opa.enabled", true);
		values.put("enterprise.security.integrations.opa.base-url", "https://opa.example.test");
		values.put("enterprise.security.integrations.redis.enabled", true);
		values.put("enterprise.security.integrations.redis.url", "rediss://redis.example.test:6379/0");
		values.put("enterprise.security.integrations.redis.username", "redis-user");
		values.put("enterprise.security.integrations.redis.password", "redis-password-value");
		return values;
	}

	static String[] propertyValuesAsPairs(Map<String, Object> values) {
		List<String> pairs = new ArrayList<>();
		values.forEach((key, value) -> pairs.add(key + "=" + value));
		return pairs.toArray(String[]::new);
	}

	static Path configurationReference() {
		Path current = Path.of("").toAbsolutePath();
		while (current != null) {
			Path candidate = current.resolve("docs/Configuration-Reference.md");
			if (Files.isRegularFile(candidate)) {
				return candidate;
			}
			current = current.getParent();
		}
		throw new IllegalStateException("docs/Configuration-Reference.md not found from working directory");
	}

	static String readConfigurationReference() {
		try {
			return Files.readString(configurationReference());
		}
		catch (IOException ex) {
			throw new IllegalStateException("Unable to read configuration reference", ex);
		}
	}

	static String section(String document, String startHeading, String endHeading) {
		int start = document.indexOf(startHeading);
		Assertions.assertTrue(start >= 0, () -> "Missing section heading: " + startHeading);
		int end = document.indexOf(endHeading, start + startHeading.length());
		Assertions.assertTrue(end > start, () -> "Missing section heading: " + endHeading);
		return document.substring(start, end);
	}

	static List<String> documentedPropertyTableNames(String document) {
		String section = section(document, "## 2. Complete Property Reference", "## 3. Enumerated Values");
		Matcher matcher = Pattern.compile("(?m)^\\| `(enterprise\\.security\\.[^`]+)` \\|")
			.matcher(section);
		List<String> names = new ArrayList<>();
		while (matcher.find()) {
			names.add(matcher.group(1));
		}
		return names;
	}

	record PropertyRow(String name, String type, String defaultValue, String validation, String description) {
	}

	static Map<String, PropertyRow> documentedPropertyRows(String document) {
		String section = section(document, "## 2. Complete Property Reference", "## 3. Enumerated Values");
		Matcher matcher = Pattern.compile(
				"(?m)^\\| `(enterprise\\.security\\.[^`]+)` \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\|$")
			.matcher(section);
		Map<String, PropertyRow> rows = new LinkedHashMap<>();
		while (matcher.find()) {
			String name = matcher.group(1);
			rows.put(name, new PropertyRow(name, matcher.group(2).trim(), matcher.group(3).trim(),
					matcher.group(4).trim(), matcher.group(5).trim()));
		}
		return rows;
	}

	static String unquoteCode(String value) {
		return value.replace("`", "").trim();
	}
}
