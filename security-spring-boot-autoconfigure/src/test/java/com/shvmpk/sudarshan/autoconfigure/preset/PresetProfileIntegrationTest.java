package com.shvmpk.sudarshan.autoconfigure.preset;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies profile configuration and environment post-processor registration through a
 * real SpringApplication startup.
 */
class PresetProfileIntegrationTest {

	@Test
	void profileYamlOverridesPresetDefaultsInBothDirections() {
		try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ProfileProbeConfiguration.class)
			.web(WebApplicationType.NONE)
			.profiles("preset-advanced")
			.run()) {
			assertEquals("advanced", context.getEnvironment().getProperty("enterprise.security.preset"));
			assertEquals("true",
					context.getEnvironment().getProperty("enterprise.security.authorization.rbac.enabled"));
			assertEquals("true", context.getEnvironment().getProperty("enterprise.security.authorization.abac.enabled"),
					"profile value must override the Advanced preset default of false");
			assertEquals("true", context.getEnvironment().getProperty("enterprise.security.audit.persistent"));
		}

		try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ProfileProbeConfiguration.class)
			.web(WebApplicationType.NONE)
			.profiles("preset-enterprise")
			.run()) {
			assertEquals("enterprise", context.getEnvironment().getProperty("enterprise.security.preset"));
			assertEquals("false", context.getEnvironment().getProperty("enterprise.security.multitenancy.enabled"),
					"profile value must override the Enterprise preset default of true");
			assertEquals("true", context.getEnvironment().getProperty("enterprise.security.policy.enabled"));
			assertEquals("true",
					context.getEnvironment().getProperty("enterprise.security.integrations.redis.enabled"));
		}
	}

	@Test
	void environmentPostProcessorIsRegisteredAndOrderedAfterConfigData() {
		assertTrue(new PresetDefaultsEnvironmentPostProcessor().getOrder() > ConfigDataEnvironmentPostProcessor.ORDER);
		try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ProfileProbeConfiguration.class)
			.web(WebApplicationType.NONE)
			.run()) {
			assertTrue(context.getEnvironment()
				.getPropertySources()
				.contains(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME));
			assertEquals("false", context.getEnvironment().getProperty("enterprise.security.authorization.enabled"));
		}
	}

	@Configuration(proxyBeanMethods = false)
	static class ProfileProbeConfiguration {

	}

}
