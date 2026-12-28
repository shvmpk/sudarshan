package com.shvmpk.sudarshan.autoconfigure.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies secrets and service URLs are not exposed by configuration {@code toString()}
 * representations while remaining usable by the framework.
 */
class ConfigurationRedactionTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withUserConfiguration(ConfigurationTestSupport.AllPropertiesConfiguration.class)
		.withPropertyValues(
				ConfigurationTestSupport.propertyValuesAsPairs(ConfigurationTestSupport.allPropertyValues()));

	@Test
	void secretsAndServiceUrlsAreRedactedFromToString() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());

			KeycloakProperties keycloak = context.getBean(KeycloakProperties.class);
			assertEquals("https://keycloak.example.test", keycloak.getServerUrl());
			assertEquals("https://keycloak.example.test/realms/customer-realm", keycloak.getIssuerUri());
			String keycloakText = keycloak.toString();
			assertTrue(keycloakText.contains("serverUrlConfigured=true"));
			assertTrue(keycloakText.contains("realmConfigured=true"));
			assertTrue(keycloakText.contains("clientIdConfigured=true"));
			assertTrue(keycloakText.contains("issuerUriConfigured=true"));
			assertFalse(keycloakText.contains("https://keycloak.example.test"));
			assertFalse(keycloakText.contains("customer-realm"));
			assertFalse(keycloakText.contains("customer-api"));
			assertTrue(keycloakText.contains("additionalClients=1"));
			assertFalse(keycloakText.contains("partner-realm"));
			assertFalse(keycloakText.contains("partner-api"));
			assertFalse(keycloakText.contains("partner-realm/protocol"));

			JwtProperties jwt = context.getBean(JwtProperties.class);
			String jwtText = jwt.toString();
			assertTrue(jwtText.contains("allowedAlgorithms=2"));
			assertTrue(jwtText.contains("jwkSetUriConfigured=true"));
			assertTrue(jwtText.contains("clockSkew=PT45S"));
			assertTrue(jwtText.contains("requiredClaims=3"));
			assertTrue(jwtText.contains("allowedTokenTypes=2"));
			assertTrue(jwtText.contains("tokenTypeConfigured=true"));
			assertTrue(jwtText.contains("audiences=1"));
			assertFalse(jwtText.contains("customer-api"));
			assertFalse(jwtText.contains("keycloak.example.test"));

			KeycloakAdminProperties admin = context.getBean(KeycloakAdminProperties.class);
			assertEquals("https://keycloak.example.test/admin", admin.getBaseUrl());
			assertEquals("sudarshan-admin", admin.getClientId());
			assertEquals("admin-secret-value", admin.getClientSecret());
			String adminText = admin.toString();
			assertTrue(adminText.contains("baseUrlConfigured=true"));
			assertTrue(adminText.contains("clientIdConfigured=true"));
			assertTrue(adminText.contains("<redacted>"));
			assertFalse(adminText.contains("https://keycloak.example.test/admin"));
			assertFalse(adminText.contains("sudarshan-admin"));
			assertFalse(adminText.contains("admin-secret-value"));

			RedisIntegrationProperties redis = context.getBean(RedisIntegrationProperties.class);
			assertEquals("rediss://redis.example.test:6379/0", redis.getUrl());
			assertEquals("redis-user", redis.getUsername());
			assertEquals("redis-password-value", redis.getPassword());
			String redisText = redis.toString();
			assertTrue(redisText.contains("urlConfigured=true"));
			assertTrue(redisText.contains("usernameConfigured=true"));
			assertTrue(redisText.contains("<redacted>"));
			assertFalse(redisText.contains("rediss://redis.example.test:6379/0"));
			assertFalse(redisText.contains("redis-user"));
			assertFalse(redisText.contains("redis-password-value"));

			OpaIntegrationProperties opa = context.getBean(OpaIntegrationProperties.class);
			assertEquals("https://opa.example.test", opa.getBaseUrl());
			String opaText = opa.toString();
			assertTrue(opaText.contains("baseUrlConfigured=true"));
			assertFalse(opaText.contains("https://opa.example.test"));

			ApiProperties api = context.getBean(ApiProperties.class);
			String apiText = api.toString();
			assertTrue(apiText.contains("publicPathsCount=1"));
			assertFalse(apiText.contains("/public/health"));
			assertTrue(context.getBean(OpenApiProperties.class).toString().contains("enabled=true"));
		});
	}

}
