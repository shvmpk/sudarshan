package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.HashMap;
import java.util.Map;

import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies standard Spring Boot binding, secure defaults, placeholders,
 * environment-variable names, and external secret-manager property sources.
 */
class ConfigurationBindingTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withUserConfiguration(ConfigurationTestSupport.AllPropertiesConfiguration.class);

	@Test
	void secureDefaultsAreBound() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure(), "context should start with secure defaults");
			for (Class<?> propertiesClass : ConfigurationTestSupport.ALL_PROPERTIES_CLASSES) {
				assertNotNull(context.getBean(propertiesClass));
			}

			SudarshanSecurityProperties root = context.getBean(SudarshanSecurityProperties.class);
			assertTrue(root.isEnabled());
			assertEquals(SudarshanSecurityProperties.Preset.BASIC, root.getPreset());

			ProviderProperties provider = context.getBean(ProviderProperties.class);
			assertEquals(ProviderProperties.ProviderType.KEYCLOAK, provider.getType());

			KeycloakProperties keycloak = context.getBean(KeycloakProperties.class);
			assertNull(keycloak.getServerUrl(), "server-url must not have a hardcoded default");
			assertNull(keycloak.getRealm(), "realm must not have a hardcoded default");
			assertNull(keycloak.getClientId(), "client-id must not have a hardcoded default");
			assertNull(keycloak.getIssuerUri(), "issuer-uri must not have a hardcoded default");
			assertTrue(keycloak.getClients().isEmpty(), "additional client registrations must be empty by default");

			KeycloakAdminProperties admin = context.getBean(KeycloakAdminProperties.class);
			assertNull(admin.getBaseUrl());
			assertNull(admin.getClientId());
			assertNull(admin.getClientSecret());

			JwtProperties jwt = context.getBean(JwtProperties.class);
			assertTrue(jwt.isValidateIssuer());
			assertTrue(jwt.isValidateAudience());
			assertEquals(java.util.List.of("RS256"), jwt.getAllowedAlgorithms());
			assertNull(jwt.getJwkSetUri());
			assertEquals(java.time.Duration.ofSeconds(30), jwt.getClockSkew());
			assertEquals(java.util.List.of("sub", "exp"), jwt.getRequiredClaims());
			assertEquals(java.util.List.of("JWT", "at+jwt"), jwt.getAllowedTokenTypes());
			assertEquals("Bearer", jwt.getTokenType());
			assertTrue(jwt.getAudiences().isEmpty());

			assertTrue(context.getBean(OAuth2Properties.class).isEnabled());
			assertTrue(context.getBean(OidcProperties.class).isEnabled());
			assertFalse(context.getBean(SsoProperties.class).isEnabled());
			assertFalse(context.getBean(FederationProperties.class).isEnabled());

			CorsProperties cors = context.getBean(CorsProperties.class);
			assertTrue(cors.isEnabled());
			assertTrue(cors.getAllowedOrigins().isEmpty(), "CORS must deny all origins by default");
			assertFalse(cors.isAllowCredentials());

			ApiProperties api = context.getBean(ApiProperties.class);
			assertTrue(api.getPublicPaths().isEmpty(), "API must be deny-by-default");
			assertEquals(com.shvmpk.sudarshan.authentication.web.CsrfProtectionMode.STATELESS_BEARER,
					api.getCsrfMode());

			assertFalse(context.getBean(OpenApiProperties.class).isEnabled(),
					"OpenAPI must be disabled by default");

			assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
			assertFalse(context.getBean(RbacProperties.class).isEnabled());
			assertFalse(context.getBean(GroupsProperties.class).isEnabled());
			assertFalse(context.getBean(PermissionsProperties.class).isEnabled());
			assertFalse(context.getBean(AnnotationsProperties.class).isEnabled());
			assertFalse(context.getBean(AbacProperties.class).isEnabled());
			assertFalse(context.getBean(IdentityManagementProperties.class).isEnabled());

			AuditProperties audit = context.getBean(AuditProperties.class);
			assertFalse(audit.isEnabled());
			assertFalse(audit.isPersistent());
			assertFalse(audit.isAsync());

			assertFalse(context.getBean(MetricsProperties.class).isEnabled());
			assertFalse(context.getBean(TracingProperties.class).isEnabled());
			assertFalse(context.getBean(MfaProperties.class).isEnabled());

			PolicyProperties policy = context.getBean(PolicyProperties.class);
			assertFalse(policy.isEnabled());
			assertEquals(PolicyProperties.PolicyProvider.INTERNAL, policy.getProvider());
			assertNull(policy.getStorage(), "policy storage must not have an unsafe implicit default");

			MultitenancyProperties multitenancy = context.getBean(MultitenancyProperties.class);
			assertFalse(multitenancy.isEnabled());
			assertNull(multitenancy.getStrategy(), "tenant strategy must not have an implicit default");
			assertEquals(TenantIsolationMode.SHARED_SCHEMA, multitenancy.getIsolation());
			assertTrue(multitenancy.isEnforceIsolation());
			assertNull(multitenancy.getClaimName());
			assertNull(multitenancy.getHeaderName());
			assertNull(multitenancy.getBaseDomain());

			OpaIntegrationProperties opa = context.getBean(OpaIntegrationProperties.class);
			assertFalse(opa.isEnabled());
			assertNull(opa.getBaseUrl());

			RedisIntegrationProperties redis = context.getBean(RedisIntegrationProperties.class);
			assertFalse(redis.isEnabled());
			assertNull(redis.getUrl());
			assertNull(redis.getUsername());
			assertNull(redis.getPassword());
		});
	}

	@Test
	void everyDocumentedPropertyBindsFromConfiguration() {
		Map<String, Object> values = ConfigurationTestSupport.allPropertyValues();
		assertEquals(59, countDocumentedPropertyKeys(values));

		this.contextRunner.withPropertyValues(ConfigurationTestSupport.propertyValuesAsPairs(values)).run(context -> {
			assertNull(context.getStartupFailure(), "context should start with every documented property bound");

			SudarshanSecurityProperties root = context.getBean(SudarshanSecurityProperties.class);
			assertTrue(root.isEnabled());
			assertEquals(SudarshanSecurityProperties.Preset.ADVANCED, root.getPreset());
			assertEquals(ProviderProperties.ProviderType.KEYCLOAK,
					context.getBean(ProviderProperties.class).getType());

			KeycloakProperties keycloak = context.getBean(KeycloakProperties.class);
			assertEquals("https://keycloak.example.test", keycloak.getServerUrl());
			assertEquals("customer-realm", keycloak.getRealm());
			assertEquals("customer-api", keycloak.getClientId());
			assertEquals("https://keycloak.example.test/realms/customer-realm", keycloak.getIssuerUri());
			assertEquals(1, keycloak.getClients().size());
			KeycloakProperties.Client client = keycloak.getClients().get(0);
			assertEquals("partner-realm", client.getRealm());
			assertEquals("partner-api", client.getClientId());
			assertEquals("https://keycloak.example.test/realms/partner-realm", client.getIssuerUri());
			assertEquals("https://keycloak.example.test/realms/partner-realm/protocol/openid-connect/certs",
					client.getJwkSetUri());
			assertEquals(java.util.List.of("partner-api"), client.getAudiences());

			KeycloakAdminProperties admin = context.getBean(KeycloakAdminProperties.class);
			assertEquals("https://keycloak.example.test/admin", admin.getBaseUrl());
			assertEquals("sudarshan-admin", admin.getClientId());
			assertEquals("admin-secret-value", admin.getClientSecret());

			JwtProperties jwt = context.getBean(JwtProperties.class);
			assertTrue(jwt.isValidateIssuer());
			assertTrue(jwt.isValidateAudience());
			assertEquals(java.util.List.of("RS256", "ES256"), jwt.getAllowedAlgorithms());
			assertEquals("https://keycloak.example.test/realms/customer-realm/protocol/openid-connect/certs",
					jwt.getJwkSetUri());
			assertEquals(java.time.Duration.ofSeconds(45), jwt.getClockSkew());
			assertEquals(java.util.List.of("sub", "exp", "azp"), jwt.getRequiredClaims());
			assertEquals(java.util.List.of("JWT", "at+jwt"), jwt.getAllowedTokenTypes());
			assertEquals("Bearer", jwt.getTokenType());
			assertEquals(java.util.List.of("customer-api"), jwt.getAudiences());
			assertTrue(context.getBean(OAuth2Properties.class).isEnabled());
			assertTrue(context.getBean(OidcProperties.class).isEnabled());
			assertTrue(context.getBean(SsoProperties.class).isEnabled());
			assertTrue(context.getBean(FederationProperties.class).isEnabled());

			CorsProperties cors = context.getBean(CorsProperties.class);
			assertTrue(cors.isEnabled());
			assertEquals(java.util.List.of("https://app.example.test", "https://admin.example.test:8443"),
					cors.getAllowedOrigins());
			assertTrue(cors.isAllowCredentials());

			ApiProperties api = context.getBean(ApiProperties.class);
			assertEquals(java.util.List.of("/public/health"), api.getPublicPaths());
			assertEquals(com.shvmpk.sudarshan.authentication.web.CsrfProtectionMode.COOKIE_SESSION,
					api.getCsrfMode());
			assertTrue(context.getBean(OpenApiProperties.class).isEnabled());

			assertTrue(context.getBean(AuthorizationProperties.class).isEnabled());
			assertTrue(context.getBean(RbacProperties.class).isEnabled());
			assertTrue(context.getBean(GroupsProperties.class).isEnabled());
			assertTrue(context.getBean(PermissionsProperties.class).isEnabled());
			assertTrue(context.getBean(AnnotationsProperties.class).isEnabled());
			assertTrue(context.getBean(AbacProperties.class).isEnabled());
			assertTrue(context.getBean(IdentityManagementProperties.class).isEnabled());

			AuditProperties audit = context.getBean(AuditProperties.class);
			assertTrue(audit.isEnabled());
			assertTrue(audit.isPersistent());
			assertTrue(audit.isAsync());
			assertTrue(context.getBean(MetricsProperties.class).isEnabled());
			assertTrue(context.getBean(TracingProperties.class).isEnabled());
			assertTrue(context.getBean(MfaProperties.class).isEnabled());

			PolicyProperties policy = context.getBean(PolicyProperties.class);
			assertTrue(policy.isEnabled());
			assertEquals(PolicyProperties.PolicyProvider.OPA, policy.getProvider());
			assertEquals(PolicyProperties.PolicyStorageType.JPA, policy.getStorage());

			MultitenancyProperties multitenancy = context.getBean(MultitenancyProperties.class);
			assertTrue(multitenancy.isEnabled());
			assertEquals(MultitenancyProperties.Strategy.TOKEN_CLAIMS, multitenancy.getStrategy());
			assertEquals(TenantIsolationMode.SCHEMA_PER_TENANT, multitenancy.getIsolation());
			assertTrue(multitenancy.isEnforceIsolation());
			assertEquals("tenant_id", multitenancy.getClaimName());
			assertEquals("X-Tenant-Id", multitenancy.getHeaderName());
			assertEquals("example.test", multitenancy.getBaseDomain());

			OpaIntegrationProperties opa = context.getBean(OpaIntegrationProperties.class);
			assertTrue(opa.isEnabled());
			assertEquals("https://opa.example.test", opa.getBaseUrl());

			RedisIntegrationProperties redis = context.getBean(RedisIntegrationProperties.class);
			assertTrue(redis.isEnabled());
			assertEquals("rediss://redis.example.test:6379/0", redis.getUrl());
			assertEquals("redis-user", redis.getUsername());
			assertEquals("redis-password-value", redis.getPassword());
		});
	}

	@Test
	void placeholdersResolveFromExternalSecretManagerPropertySource() {
		Map<String, Object> externalSecrets = Map.of(
				"SECRET_KEYCLOAK_SERVER_URL", "https://secret-keycloak.example.test",
				"SECRET_REALM", "secret-realm",
				"SECRET_ADMIN_CLIENT_SECRET", "secret-manager-admin-secret",
				"SECRET_REDIS_PASSWORD", "secret-manager-redis-password");

		this.contextRunner
			.withInitializer(context -> context.getEnvironment()
				.getPropertySources()
				.addFirst(new MapPropertySource("externalSecretManager", externalSecrets)))
			.withPropertyValues(
					"enterprise.security.keycloak.server-url=${SECRET_KEYCLOAK_SERVER_URL}",
					"enterprise.security.keycloak.realm=${SECRET_REALM}",
					"enterprise.security.keycloak.admin.client-secret=${SECRET_ADMIN_CLIENT_SECRET}",
					"enterprise.security.integrations.redis.password=${SECRET_REDIS_PASSWORD}")
			.run(context -> {
				assertNull(context.getStartupFailure(), "context should start with placeholder-backed secrets");
				KeycloakProperties keycloak = context.getBean(KeycloakProperties.class);
				assertEquals("https://secret-keycloak.example.test", keycloak.getServerUrl());
				assertEquals("secret-realm", keycloak.getRealm());
				assertEquals("secret-manager-admin-secret",
						context.getBean(KeycloakAdminProperties.class).getClientSecret());
				assertEquals("secret-manager-redis-password",
						context.getBean(RedisIntegrationProperties.class).getPassword());
			});
	}

	@Test
	void canonicalEnvironmentVariableNamesBind() {
		Map<String, Object> environmentVariables = new HashMap<>();
		environmentVariables.put("ENTERPRISE_SECURITY_PRESET", "ADVANCED");
		environmentVariables.put("ENTERPRISE_SECURITY_PROVIDER_TYPE", "KEYCLOAK");
		environmentVariables.put("ENTERPRISE_SECURITY_KEYCLOAK_SERVERURL", "https://env-keycloak.example.test");
		environmentVariables.put("ENTERPRISE_SECURITY_KEYCLOAK_ISSUERURI",
				"https://env-keycloak.example.test/realms/env");
		environmentVariables.put("ENTERPRISE_SECURITY_KEYCLOAK_ADMIN_CLIENTSECRET", "env-admin-secret");
		environmentVariables.put("ENTERPRISE_SECURITY_JWT_VALIDATEISSUER", "true");
		environmentVariables.put("ENTERPRISE_SECURITY_JWT_ALLOWEDALGORITHMS_0", "ES256");
		environmentVariables.put("ENTERPRISE_SECURITY_JWT_CLOCKSKEW", "45s");
		environmentVariables.put("ENTERPRISE_SECURITY_KEYCLOAK_CLIENTS_0_REALM", "env-realm");
		environmentVariables.put("ENTERPRISE_SECURITY_KEYCLOAK_CLIENTS_0_CLIENTID", "env-client");
		environmentVariables.put("ENTERPRISE_SECURITY_POLICY_STORAGE", "jpa");
		environmentVariables.put("ENTERPRISE_SECURITY_MULTITENANCY_STRATEGY", "token-claims");
		environmentVariables.put("ENTERPRISE_SECURITY_MULTITENANCY_ENFORCEISOLATION", "true");
		environmentVariables.put("ENTERPRISE_SECURITY_CORS_ALLOWEDORIGINS_0", "https://env-app.example.test");

		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources()
			.replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
					new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
							environmentVariables));
		ConfigurationPropertySources.attach(environment);
		Binder binder = Binder.get(environment);

		SudarshanSecurityProperties root = binder.bindOrCreate("enterprise.security",
				SudarshanSecurityProperties.class);
		assertEquals(SudarshanSecurityProperties.Preset.ADVANCED, root.getPreset());

		KeycloakProperties keycloak = binder.bindOrCreate("enterprise.security.keycloak", KeycloakProperties.class);
		assertEquals("https://env-keycloak.example.test", keycloak.getServerUrl());
		assertEquals("https://env-keycloak.example.test/realms/env", keycloak.getIssuerUri());
		assertEquals("env-admin-secret",
				binder.bindOrCreate("enterprise.security.keycloak.admin", KeycloakAdminProperties.class)
					.getClientSecret());
		JwtProperties boundJwt = binder.bindOrCreate("enterprise.security.jwt", JwtProperties.class);
		assertTrue(boundJwt.isValidateIssuer());
		assertEquals(java.util.List.of("ES256"), boundJwt.getAllowedAlgorithms());
		assertEquals(java.time.Duration.ofSeconds(45), boundJwt.getClockSkew());
		KeycloakProperties boundKeycloak = binder.bindOrCreate("enterprise.security.keycloak",
				KeycloakProperties.class);
		assertEquals("env-realm", boundKeycloak.getClients().get(0).getRealm());
		assertEquals("env-client", boundKeycloak.getClients().get(0).getClientId());
		assertEquals(PolicyProperties.PolicyStorageType.JPA,
				binder.bindOrCreate("enterprise.security.policy", PolicyProperties.class).getStorage());
		assertEquals(MultitenancyProperties.Strategy.TOKEN_CLAIMS,
				binder.bindOrCreate("enterprise.security.multitenancy", MultitenancyProperties.class).getStrategy());
		assertEquals(java.util.List.of("https://env-app.example.test"),
				binder.bindOrCreate("enterprise.security.cors", CorsProperties.class).getAllowedOrigins());
	}

	@Test
	void unknownEnumValueFailsBinding() {
		this.contextRunner.withPropertyValues("enterprise.security.preset=invalid-preset").run(context -> {
			assertNotNull(context.getStartupFailure());
			assertTrue(allMessages(context.getStartupFailure()).contains("enterprise.security.preset"));
		});
	}

	private static int countDocumentedPropertyKeys(Map<String, Object> values) {
		return values.keySet()
			.stream()
			.map(key -> key.startsWith("enterprise.security.keycloak.clients[")
					? "enterprise.security.keycloak.clients"
					: key.replaceAll("\\[\\d+\\]$", ""))
			.collect(java.util.stream.Collectors.toSet())
			.size();
	}

	private static String allMessages(Throwable failure) {
		StringBuilder messages = new StringBuilder();
		Throwable current = failure;
		while (current != null) {
			if (current.getMessage() != null) {
				messages.append(current.getMessage()).append('\n');
			}
			current = current.getCause();
		}
		return messages.toString();
	}

}
