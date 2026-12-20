package com.shvmpk.sudarshan.autoconfigure.startup;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

import org.junit.jupiter.api.Test;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies startup validation rules, active validation groups, and sanitized
 * missing-module and missing-bean messages.
 */
class SudarshanConfigurationValidatorTest {

	@Test
	void validBasicConfigurationPassesWithoutOptionalModulesOrBeans() {
		assertTrue(validate(Map.of(), false, Set.of(), null).isEmpty());
	}

	@Test
	void inactiveFeatureSettingsNeverRequireFieldsOrModules() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.identity-management.enabled", "false");
		values.put("enterprise.security.keycloak.admin.client-secret", " ");
		values.put("enterprise.security.policy.enabled", "false");
		values.put("enterprise.security.multitenancy.enabled", "false");
		values.put("enterprise.security.audit.enabled", "false");
		values.put("enterprise.security.integrations.opa.enabled", "false");
		values.put("enterprise.security.integrations.redis.enabled", "false");
		assertTrue(validate(values, false, Set.of(), null).isEmpty());
	}

	@Test
	void lockedBasicFlagsAndIsolationEnforcementAreReportedTogether() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.enabled", "false");
		values.put("enterprise.security.authentication.oauth2.enabled", "false");
		values.put("enterprise.security.authentication.oidc.enabled", "false");
		values.put("enterprise.security.jwt.validate-issuer", "false");
		values.put("enterprise.security.jwt.validate-audience", "false");
		values.put("enterprise.security.cors.enabled", "false");
		values.put("enterprise.security.multitenancy.enforce-isolation", "false");

		List<String> errors = validate(values, true, Set.of(), null);

		assertEquals(Set.of(ValidationMessages.FRAMEWORK_ENABLED_LOCKED,
				ValidationMessages.OAUTH2_ENABLED_LOCKED,
				ValidationMessages.OIDC_ENABLED_LOCKED,
				ValidationMessages.JWT_VALIDATE_ISSUER_LOCKED,
				ValidationMessages.JWT_VALIDATE_AUDIENCE_LOCKED,
				ValidationMessages.CORS_ENABLED_LOCKED,
				ValidationMessages.MULTITENANCY_ISOLATION_ENFORCEMENT_LOCKED), new LinkedHashSet<>(errors));
	}

	@Test
	void requiredKeycloakConnectionSettingsFailWithSanitizedMessages() {
		StandardEnvironment environment = new StandardEnvironment();
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.keycloak.server-url", " ");
		values.put("enterprise.security.keycloak.realm", "");
		values.put("enterprise.security.keycloak.client-id", "\t");
		environment.getPropertySources().addFirst(new MapPropertySource("test", values));
		BoundSudarshanConfiguration configuration = SudarshanConfigurationBinder.bind(environment);

		List<String> errors = new SudarshanConfigurationValidator(name -> true)
			.validate(configuration, environment, type -> false);

		assertEquals(Set.of(ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED,
				ValidationMessages.KEYCLOAK_REALM_REQUIRED,
				ValidationMessages.KEYCLOAK_CLIENT_ID_REQUIRED,
				ValidationMessages.KEYCLOAK_ISSUER_URI_REQUIRED), new LinkedHashSet<>(errors));
	}

	@Test
	void authorizationSubFeaturesRequireTheAuthorizationParent() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.authorization.rbac.enabled", "true");
		values.put("enterprise.security.authorization.groups.enabled", "true");
		values.put("enterprise.security.authorization.permissions.enabled", "true");
		values.put("enterprise.security.authorization.annotations.enabled", "true");
		values.put("enterprise.security.authorization.abac.enabled", "true");

		List<String> errors = validate(values, true, Set.of(), null);

		assertEquals(Set.of(ValidationMessages.RBAC_REQUIRES_AUTHORIZATION,
				ValidationMessages.GROUPS_REQUIRES_AUTHORIZATION,
				ValidationMessages.PERMISSIONS_REQUIRES_AUTHORIZATION,
				ValidationMessages.ANNOTATIONS_REQUIRES_AUTHORIZATION,
				ValidationMessages.ABAC_REQUIRES_AUTHORIZATION), new LinkedHashSet<>(errors));
	}

	@Test
	void multitenancyStrategyRequiresStrategySpecificSettingsAndCustomResolver() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.multitenancy.enabled", "true");
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_STRATEGY_REQUIRED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));

		values.put("enterprise.security.multitenancy.strategy", "token-claims");
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_CLAIM_NAME_REQUIRED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		values.put("enterprise.security.multitenancy.claim-name", "tenant_id");
		assertTrue(validate(values, true, Set.of(), null).isEmpty());

		values.put("enterprise.security.multitenancy.strategy", "header");
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_HEADER_NAME_REQUIRED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		values.put("enterprise.security.multitenancy.header-name", "X-Tenant-Id");
		assertTrue(validate(values, true, Set.of(), null).isEmpty());

		values.put("enterprise.security.multitenancy.strategy", "subdomain");
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_BASE_DOMAIN_REQUIRED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		values.put("enterprise.security.multitenancy.base-domain", "example.test");
		assertTrue(validate(values, true, Set.of(), null).isEmpty());

		values.put("enterprise.security.multitenancy.strategy", "custom");
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_CUSTOM_REQUIRES_TENANT_RESOLVER),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		assertTrue(validate(values, true, Set.of(TenantResolver.class), null).isEmpty());
	}

	@Test
	void policyRulesCoverStorageProviderEngineAndDatasource() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.policy.enabled", "true");
		assertEquals(Set.of(ValidationMessages.POLICY_STORAGE_REQUIRED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));

		values.put("enterprise.security.policy.storage", "jpa");
		assertEquals(Set.of(ValidationMessages.POLICY_JPA_STORAGE_REQUIRES_DATASOURCE),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		assertTrue(validate(values, true, Set.of(), "jdbc:postgresql://db.internal/sudarshan").isEmpty());
		assertTrue(validate(values, true, Set.of(javax.sql.DataSource.class), null).isEmpty());

		values.put("enterprise.security.policy.storage", "custom");
		assertEquals(Set.of(ValidationMessages.POLICY_CUSTOM_STORAGE_REQUIRES_STORAGE),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));
		assertTrue(validate(values, true, Set.of(PolicyStorage.class), null).isEmpty());

		Map<String, Object> customProvider = new HashMap<>();
		customProvider.put("enterprise.security.policy.enabled", "true");
		customProvider.put("enterprise.security.policy.storage", "jpa");
		customProvider.put("enterprise.security.policy.provider", "custom");
		assertEquals(Set.of(ValidationMessages.POLICY_CUSTOM_REQUIRES_ENGINE),
				new LinkedHashSet<>(validate(customProvider, true, Set.of(), "jdbc:postgresql://db.internal/sudarshan")));
		assertTrue(validate(customProvider, true, Set.of(PolicyEngine.class),
				"jdbc:postgresql://db.internal/sudarshan").isEmpty());

		Map<String, Object> opaProvider = new HashMap<>();
		opaProvider.put("enterprise.security.policy.enabled", "true");
		opaProvider.put("enterprise.security.policy.storage", "jpa");
		opaProvider.put("enterprise.security.policy.provider", "opa");
		assertEquals(Set.of(ValidationMessages.POLICY_PROVIDER_OPA_REQUIRES_INTEGRATION),
				new LinkedHashSet<>(validate(opaProvider, true, Set.of(),
						"jdbc:postgresql://db.internal/sudarshan")));
	}

	@Test
	void auditRulesCoverParentRequirementsAndPersistentStore() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.audit.persistent", "true");
		assertEquals(Set.of(ValidationMessages.AUDIT_PERSISTENT_REQUIRES_AUDIT_ENABLED),
				new LinkedHashSet<>(validate(values, true, Set.of(), null)));

		values.put("enterprise.security.audit.async", "true");
		assertTrue(validate(values, true, Set.of(), null).contains(ValidationMessages.AUDIT_ASYNC_REQUIRES_AUDIT_ENABLED));

		Map<String, Object> enabled = new HashMap<>();
		enabled.put("enterprise.security.audit.enabled", "true");
		enabled.put("enterprise.security.audit.persistent", "true");
		assertEquals(Set.of(ValidationMessages.AUDIT_PERSISTENT_REQUIRES_STORE),
				new LinkedHashSet<>(validate(enabled, true, Set.of(), null)));
		assertTrue(validate(enabled, true, Set.of(), "jdbc:postgresql://db.internal/sudarshan").isEmpty());
		assertTrue(validate(enabled, true, Set.of(AuditSink.class), null).isEmpty());
		assertTrue(validate(enabled, true, Set.of(javax.sql.DataSource.class), null).isEmpty());
	}

	@Test
	void optionalFeatureGroupsActivateOnlyWhenEnabled() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.identity-management.enabled", "true");
		values.put("enterprise.security.integrations.opa.enabled", "true");
		values.put("enterprise.security.integrations.redis.enabled", "true");

		Set<String> errors = new LinkedHashSet<>(validate(values, true, Set.of(), null));

		assertTrue(errors.contains(ValidationMessages.KEYCLOAK_ADMIN_BASE_URL_REQUIRED));
		assertTrue(errors.contains(ValidationMessages.KEYCLOAK_ADMIN_CLIENT_ID_REQUIRED));
		assertTrue(errors.contains(ValidationMessages.KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED));
		assertTrue(errors.contains(ValidationMessages.OPA_BASE_URL_REQUIRED));
		assertTrue(errors.contains(ValidationMessages.REDIS_URL_REQUIRED));
	}

	@Test
	void invalidCorsOriginsNeverEchoRejectedValuesOrSecrets() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.cors.allowed-origins[0]", "https://user:super-secret@app.example.test/path");
		values.put("enterprise.security.keycloak.admin.client-secret", "admin-secret-value");

		List<String> errors = validate(values, true, Set.of(), null);

		assertTrue(errors.contains(ValidationMessages.CORS_ORIGINS_INVALID));
		assertTrue(errors.stream().noneMatch(message -> message.contains("super-secret")));
		assertTrue(errors.stream().noneMatch(message -> message.contains("admin-secret-value")));
		assertTrue(errors.stream().noneMatch(message -> message.contains("app.example.test")));
	}

	@Test
	void missingOptionalModulesReportFeaturePropertyModuleClassAndRemediation() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.authorization.enabled", "true");
		values.put("enterprise.security.authorization.rbac.enabled", "true");
		values.put("enterprise.security.authorization.groups.enabled", "true");
		values.put("enterprise.security.authorization.permissions.enabled", "true");
		values.put("enterprise.security.authorization.annotations.enabled", "true");
		values.put("enterprise.security.authorization.abac.enabled", "true");
		values.put("enterprise.security.identity-management.enabled", "true");
		values.put("enterprise.security.keycloak.admin.base-url", "https://keycloak.example.test/admin");
		values.put("enterprise.security.keycloak.admin.client-id", "sudarshan-admin");
		values.put("enterprise.security.keycloak.admin.client-secret", "admin-secret-value");
		values.put("enterprise.security.audit.enabled", "true");
		values.put("enterprise.security.policy.enabled", "true");
		values.put("enterprise.security.policy.storage", "jpa");
		values.put("enterprise.security.multitenancy.enabled", "true");
		values.put("enterprise.security.multitenancy.strategy", "token-claims");
		values.put("enterprise.security.multitenancy.claim-name", "tenant_id");
		values.put("enterprise.security.mfa.enabled", "true");
		values.put("enterprise.security.authentication.sso.enabled", "true");
		values.put("enterprise.security.authentication.federation.enabled", "true");
		values.put("enterprise.security.observability.metrics.enabled", "true");
		values.put("enterprise.security.observability.tracing.enabled", "true");
		values.put("enterprise.security.integrations.opa.enabled", "true");
		values.put("enterprise.security.integrations.opa.base-url", "https://opa.example.test");
		values.put("enterprise.security.integrations.redis.enabled", "true");
		values.put("enterprise.security.integrations.redis.url", "rediss://redis.example.test:6379/0");

		List<String> errors = validate(values, false, Set.of(), "jdbc:postgresql://db.internal/sudarshan");

		Map<String, String> expected = new LinkedHashMap<>();
		expected.put("enterprise.security.authorization.rbac.enabled",
				moduleMessage("RBAC authorization", "enterprise.security.authorization.rbac.enabled",
						"security-authorization", "com.shvmpk.sudarshan.authorization.AuthorizationModule"));
		expected.put("enterprise.security.authorization.groups.enabled",
				moduleMessage("group authorization", "enterprise.security.authorization.groups.enabled",
						"security-authorization", "com.shvmpk.sudarshan.authorization.AuthorizationModule"));
		expected.put("enterprise.security.authorization.permissions.enabled",
				moduleMessage("permission management", "enterprise.security.authorization.permissions.enabled",
						"security-authorization", "com.shvmpk.sudarshan.authorization.AuthorizationModule"));
		expected.put("enterprise.security.authorization.annotations.enabled",
				moduleMessage("authorization annotations", "enterprise.security.authorization.annotations.enabled",
						"security-authorization", "com.shvmpk.sudarshan.authorization.AuthorizationModule"));
		expected.put("enterprise.security.authorization.abac.enabled",
				moduleMessage("ABAC", "enterprise.security.authorization.abac.enabled",
						"security-abac", "com.shvmpk.sudarshan.abac.AbacModule"));
		expected.put("enterprise.security.identity-management.enabled",
				moduleMessage("identity management", "enterprise.security.identity-management.enabled",
						"security-keycloak", "com.shvmpk.sudarshan.keycloak.KeycloakModule"));
		expected.put("enterprise.security.audit.enabled",
				moduleMessage("audit", "enterprise.security.audit.enabled",
						"security-audit", "com.shvmpk.sudarshan.audit.AuditModule"));
		expected.put("enterprise.security.policy.enabled",
				moduleMessage("policy management", "enterprise.security.policy.enabled",
						"security-policy", "com.shvmpk.sudarshan.policy.PolicyModule"));
		expected.put("enterprise.security.multitenancy.enabled",
				moduleMessage("multi-tenancy", "enterprise.security.multitenancy.enabled",
						"security-multitenancy", "com.shvmpk.sudarshan.multitenancy.MultitenancyModule"));
		expected.put("enterprise.security.mfa.enabled",
				moduleMessage("MFA", "enterprise.security.mfa.enabled",
						"security-keycloak", "com.shvmpk.sudarshan.keycloak.KeycloakModule"));
		expected.put("enterprise.security.authentication.sso.enabled",
				moduleMessage("SSO", "enterprise.security.authentication.sso.enabled",
						"security-keycloak", "com.shvmpk.sudarshan.keycloak.KeycloakModule"));
		expected.put("enterprise.security.authentication.federation.enabled",
				moduleMessage("identity federation", "enterprise.security.authentication.federation.enabled",
						"security-keycloak", "com.shvmpk.sudarshan.keycloak.KeycloakModule"));
		expected.put("enterprise.security.observability.metrics.enabled",
				moduleMessage("metrics", "enterprise.security.observability.metrics.enabled",
						"micrometer-core", "io.micrometer.core.instrument.MeterRegistry"));
		expected.put("enterprise.security.observability.tracing.enabled",
				moduleMessage("distributed tracing", "enterprise.security.observability.tracing.enabled",
						"micrometer-tracing", "io.micrometer.tracing.Tracer"));
		expected.put("enterprise.security.integrations.opa.enabled",
				moduleMessage("OPA integration", "enterprise.security.integrations.opa.enabled",
						"security-policy", "com.shvmpk.sudarshan.policy.PolicyModule"));
		expected.put("enterprise.security.integrations.redis.enabled",
				moduleMessage("Redis integration", "enterprise.security.integrations.redis.enabled",
						"spring-data-redis", "org.springframework.data.redis.connection.RedisConnectionFactory"));

		assertEquals(new LinkedHashSet<>(expected.values()), new LinkedHashSet<>(errors));
		for (String error : errors) {
			assertFalse(error.contains("admin-secret-value"), "module errors must never include secrets");
		}
	}

	@Test
	void additionalKeycloakClientRegistrationsMustBeCompleteAndConsistent() {
		Map<String, Object> valid = new HashMap<>();
		valid.put("enterprise.security.keycloak.clients[0].realm", "partner-realm");
		valid.put("enterprise.security.keycloak.clients[0].client-id", "partner-api");
		valid.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/partner-realm");
		valid.put("enterprise.security.keycloak.clients[0].jwk-set-uri",
				"https://keycloak.example.test/realms/partner-realm/jwks");
		valid.put("enterprise.security.keycloak.clients[0].audiences[0]", "partner-api");
		assertTrue(validate(valid, true, Set.of(), null).isEmpty());

		Map<String, Object> missingFields = new HashMap<>();
		missingFields.put("enterprise.security.keycloak.clients[0].realm", " ");
		missingFields.put("enterprise.security.keycloak.clients[0].client-id", "");
		missingFields.put("enterprise.security.keycloak.clients[0].issuer-uri", "not-a-url");
		assertEquals(Set.of(ValidationMessages.KEYCLOAK_CLIENT_REGISTRATION_INVALID),
				new LinkedHashSet<>(validate(missingFields, true, Set.of(), null)));

		Map<String, Object> unsafeJwkUri = new HashMap<>();
		unsafeJwkUri.put("enterprise.security.keycloak.clients[0].realm", "partner-realm");
		unsafeJwkUri.put("enterprise.security.keycloak.clients[0].client-id", "partner-api");
		unsafeJwkUri.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/partner-realm");
		unsafeJwkUri.put("enterprise.security.keycloak.clients[0].jwk-set-uri",
				"https://user:secret@keycloak.example.test/jwks");
		List<String> unsafeErrors = validate(unsafeJwkUri, true, Set.of(), null);
		assertEquals(Set.of(ValidationMessages.KEYCLOAK_CLIENT_REGISTRATION_INVALID),
				new LinkedHashSet<>(unsafeErrors));
		assertTrue(unsafeErrors.stream().noneMatch(message -> message.contains("secret")));

		Map<String, Object> blankAudience = new HashMap<>();
		blankAudience.put("enterprise.security.keycloak.clients[0].realm", "partner-realm");
		blankAudience.put("enterprise.security.keycloak.clients[0].client-id", "partner-api");
		blankAudience.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/partner-realm");
		blankAudience.put("enterprise.security.keycloak.clients[0].audiences[0]", " ");
		assertEquals(Set.of(ValidationMessages.KEYCLOAK_CLIENT_REGISTRATION_INVALID),
				new LinkedHashSet<>(validate(blankAudience, true, Set.of(), null)));

		Map<String, Object> conflictingJwkUri = new HashMap<>();
		conflictingJwkUri.put("enterprise.security.keycloak.clients[0].realm", "customer-realm");
		conflictingJwkUri.put("enterprise.security.keycloak.clients[0].client-id", "customer-web");
		conflictingJwkUri.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/customer-realm");
		conflictingJwkUri.put("enterprise.security.keycloak.clients[0].jwk-set-uri",
				"https://keycloak.example.test/other/jwks");
		assertEquals(Set.of(ValidationMessages.KEYCLOAK_CLIENT_REGISTRATION_INVALID),
				new LinkedHashSet<>(validate(conflictingJwkUri, true, Set.of(), null)));

		Map<String, Object> sharedIssuerSameUri = new HashMap<>();
		sharedIssuerSameUri.put("enterprise.security.jwt.jwk-set-uri",
				"https://keycloak.example.test/realms/customer-realm/jwks");
		sharedIssuerSameUri.put("enterprise.security.keycloak.clients[0].realm", "customer-realm");
		sharedIssuerSameUri.put("enterprise.security.keycloak.clients[0].client-id", "customer-web");
		sharedIssuerSameUri.put("enterprise.security.keycloak.clients[0].issuer-uri",
				"https://keycloak.example.test/realms/customer-realm");
		assertTrue(validate(sharedIssuerSameUri, true, Set.of(), null).isEmpty());
	}

@Test
	void optionalModulesPresentSatisfyModuleChecks() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.authorization.enabled", "true");
		values.put("enterprise.security.authorization.rbac.enabled", "true");
		assertTrue(validate(values, true, Set.of(), null).isEmpty());
	}

	private static String moduleMessage(String feature, String property, String module, String className) {
		return ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
			.replace("{feature}", feature)
			.replace("{property}", property)
			.replace("{module}", module)
			.replace("{className}", className);
	}

	private static List<String> validate(Map<String, Object> overrides, boolean classesPresent,
			Set<Class<?>> beans, String datasourceUrl) {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.keycloak.server-url", "https://keycloak.example.test");
		values.put("enterprise.security.keycloak.realm", "customer-realm");
		values.put("enterprise.security.keycloak.client-id", "customer-api");
		values.put("enterprise.security.keycloak.issuer-uri",
				"https://keycloak.example.test/realms/customer-realm");
		values.putAll(overrides);
		if (datasourceUrl != null) {
			values.put("spring.datasource.url", datasourceUrl);
		}
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources().addFirst(new MapPropertySource("test", values));
		BoundSudarshanConfiguration configuration = SudarshanConfigurationBinder.bind(environment);
		SudarshanConfigurationValidator validator = new SudarshanConfigurationValidator(name -> classesPresent);
		return validator.validate(configuration, environment, beans::contains)
			.stream()
			.collect(Collectors.toList());
	}

}
