package com.shvmpk.sudarshan.autoconfigure.preset;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanOpenApiEnvironmentPostProcessorTest {

	private final PresetDefaultsEnvironmentPostProcessor presetPostProcessor = new PresetDefaultsEnvironmentPostProcessor();

	private final SudarshanOpenApiEnvironmentPostProcessor openApiPostProcessor = new SudarshanOpenApiEnvironmentPostProcessor();

	@Test
	void disablesSpringDocEndpointsBelowExplicitYamlWhileKeepingPresetDefaultsLast() {
		assertEquals(ConfigDataEnvironmentPostProcessor.ORDER + 2, this.openApiPostProcessor.getOrder());
		StandardEnvironment environment = new StandardEnvironment();
		this.presetPostProcessor.postProcessEnvironment(environment, null);
		this.openApiPostProcessor.postProcessEnvironment(environment, null);

		assertEquals("false", environment.getProperty("springdoc.api-docs.enabled"));
		assertEquals("false", environment.getProperty("springdoc.swagger-ui.enabled"));
		assertEquals(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME, lastSourceName(environment));

		this.openApiPostProcessor.postProcessEnvironment(environment, null);
		long count = environment.getPropertySources()
			.stream()
			.filter(source -> SudarshanOpenApiEnvironmentPostProcessor.OPENAPI_DEFAULTS_SOURCE_NAME
				.equals(source.getName()))
			.count();
		assertEquals(1, count);
	}

	@Test
	void backsOffWhenOpenApiFeatureIsExplicitlyEnabled() {
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources()
			.addFirst(new MapPropertySource("explicit", Map.of("enterprise.security.openapi.enabled", "true")));
		this.presetPostProcessor.postProcessEnvironment(environment, null);
		this.openApiPostProcessor.postProcessEnvironment(environment, null);

		assertFalse(environment.getPropertySources()
			.contains(SudarshanOpenApiEnvironmentPostProcessor.OPENAPI_DEFAULTS_SOURCE_NAME));
		assertNull(environment.getProperty("springdoc.api-docs.enabled"));
		assertNull(environment.getProperty("springdoc.swagger-ui.enabled"));
	}

	@Test
	void explicitSpringDocPropertyStillOverridesDefaultSource() {
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources()
			.addFirst(new MapPropertySource("explicit", Map.of("springdoc.api-docs.enabled", "true")));
		this.presetPostProcessor.postProcessEnvironment(environment, null);
		this.openApiPostProcessor.postProcessEnvironment(environment, null);

		assertTrue(environment.getPropertySources()
			.contains(SudarshanOpenApiEnvironmentPostProcessor.OPENAPI_DEFAULTS_SOURCE_NAME));
		assertEquals("true", environment.getProperty("springdoc.api-docs.enabled"));
		assertEquals("false", environment.getProperty("springdoc.swagger-ui.enabled"));
	}

	private static String lastSourceName(StandardEnvironment environment) {
		String last = null;
		for (org.springframework.core.env.PropertySource<?> source : environment.getPropertySources()) {
			last = source.getName();
		}
		return last;
	}

}
