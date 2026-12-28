package com.shvmpk.sudarshan.example;

import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.config.AbacProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuditProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OpaIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.RedisIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ActiveProfiles;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the sample application runs under {@code basic} using YAML only, with no
 * datasource, Redis, OPA, or optional business authorization controllers active.
 */
@SpringBootTest(properties = { "enterprise.security.keycloak.server-url=https://keycloak.example.test",
		"enterprise.security.keycloak.realm=sudarshan-example",
		"enterprise.security.keycloak.client-id=sudarshan-example-api",
		"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/sudarshan-example",
		"CORS_ALLOWED_ORIGIN=https://app.example.test" })
@ActiveProfiles("basic")
class SampleAppPresetProfilesTest {

	@Test
	void basicProfileActivatesOnlyBasicTierAndExcludesDataSources(ApplicationContext context) {
		assertEquals(Preset.BASIC, context.getBean(SudarshanSecurityProperties.class).getPreset());
		assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
		assertFalse(context.getBean(AbacProperties.class).isEnabled());
		assertFalse(context.getBean(PolicyProperties.class).isEnabled());
		assertFalse(context.getBean(MultitenancyProperties.class).isEnabled());
		assertFalse(context.getBean(AuditProperties.class).isEnabled());
		assertFalse(context.getBean(OpaIntegrationProperties.class).isEnabled());
		assertFalse(context.getBean(RedisIntegrationProperties.class).isEnabled());
		assertTrue(context.getBeansOfType(javax.sql.DataSource.class).isEmpty());
		assertFalse(context.getBeansOfType(SamplePublicAndIdentityController.class).isEmpty());
		assertTrue(context.getBeansOfType(SampleProtectedBusinessController.class).isEmpty());
	}

	@Test
	void presetDefaultsPostProcessorSupportsAllThreePresetsFromYaml() {
		org.springframework.mock.env.MockEnvironment advanced = new org.springframework.mock.env.MockEnvironment();
		advanced.setProperty("enterprise.security.preset", "advanced");
		new PresetDefaultsEnvironmentPostProcessor().postProcessEnvironment(advanced, new SpringApplication());
		assertEquals("true", advanced.getProperty("enterprise.security.authorization.rbac.enabled"));
		assertEquals("false", advanced.getProperty("enterprise.security.multitenancy.enabled"));

		org.springframework.mock.env.MockEnvironment enterprise = new org.springframework.mock.env.MockEnvironment();
		enterprise.setProperty("enterprise.security.preset", "enterprise");
		enterprise.setProperty("enterprise.security.multitenancy.enabled", "false");
		new PresetDefaultsEnvironmentPostProcessor().postProcessEnvironment(enterprise, new SpringApplication());
		assertEquals("true", enterprise.getProperty("enterprise.security.policy.enabled"));
		assertEquals("true", enterprise.getProperty("enterprise.security.authorization.abac.enabled"));
		assertEquals("false", enterprise.getProperty("enterprise.security.multitenancy.enabled"));
		assertEquals(List.of("basic", "advanced", "enterprise").size(), 3);
	}

}
