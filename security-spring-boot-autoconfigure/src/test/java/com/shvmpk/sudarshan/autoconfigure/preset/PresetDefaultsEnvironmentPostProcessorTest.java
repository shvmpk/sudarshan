package com.shvmpk.sudarshan.autoconfigure.preset;

import java.util.HashMap;
import java.util.Map;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies preset default resolution, precedence, idempotence, and ordering.
 */
class PresetDefaultsEnvironmentPostProcessorTest {

	private final PresetDefaultsEnvironmentPostProcessor postProcessor = new PresetDefaultsEnvironmentPostProcessor();

	@Test
	void ordersAfterConfigDataEnvironmentPostProcessor() {
		assertEquals(ConfigDataEnvironmentPostProcessor.ORDER + 1, this.postProcessor.getOrder());
		assertTrue(this.postProcessor.getOrder() > ConfigDataEnvironmentPostProcessor.ORDER);
	}

	@Test
	void defaultsToBasicAndInsertsLowestPrecedenceSource() {
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources().addFirst(explicit("https://keycloak.example.test"));

		this.postProcessor.postProcessEnvironment(environment, null);

		assertTrue(environment.getPropertySources()
			.contains(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME));
		assertEquals(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME, lastSourceName(environment));
		assertEquals("basic", environment.getProperty("enterprise.security.preset", "basic"));
		assertEquals("true", environment.getProperty("enterprise.security.enabled"));
		assertEquals("keycloak", environment.getProperty("enterprise.security.provider.type"));
		assertEquals("false", environment.getProperty("enterprise.security.authorization.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.authorization.rbac.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.audit.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.policy.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.multitenancy.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.integrations.opa.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.integrations.redis.enabled"));
	}

	@Test
	void resolvesPresetCaseInsensitivelyAfterTrimming() {
		StandardEnvironment environment = new StandardEnvironment();
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.preset", "  AdVaNcEd  ");
		environment.getPropertySources().addFirst(new MapPropertySource("explicit", values));

		this.postProcessor.postProcessEnvironment(environment, null);

		assertEquals("true", environment.getProperty("enterprise.security.authorization.enabled"));
		assertEquals("true", environment.getProperty("enterprise.security.audit.enabled"));
		assertEquals("true", environment.getProperty("enterprise.security.audit.persistent"));
		assertEquals("true", environment.getProperty("enterprise.security.observability.metrics.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.authorization.abac.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.observability.tracing.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.multitenancy.enabled"));
	}

	@Test
	void rejectsBlankAndUnknownPresetValuesWithoutEchoingThem() {
		for (String invalid : new String[] { "", "   ", "platinum", "basic-ish" }) {
			StandardEnvironment environment = new StandardEnvironment();
			Map<String, Object> values = new HashMap<>();
			values.put("enterprise.security.preset", invalid);
			environment.getPropertySources().addFirst(new MapPropertySource("explicit", values));

			SudarshanConfigurationException exception = assertThrows(SudarshanConfigurationException.class,
					() -> this.postProcessor.postProcessEnvironment(environment, null));
			assertEquals(ValidationMessages.INVALID_PRESET_VALUE, exception.getMessage());
			assertNull(exception.getCause());
			if (!invalid.isBlank()) {
				assertFalse(exception.getMessage().contains(invalid));
			}
		}
	}

	@Test
	void explicitPropertiesOverridePresetDefaultsInBothDirections() {
		StandardEnvironment environment = new StandardEnvironment();
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.preset", "enterprise");
		values.put("enterprise.security.multitenancy.enabled", "false");
		values.put("enterprise.security.audit.enabled", "false");
		environment.getPropertySources().addFirst(new MapPropertySource("explicit", values));

		this.postProcessor.postProcessEnvironment(environment, null);

		assertEquals("false", environment.getProperty("enterprise.security.multitenancy.enabled"));
		assertEquals("false", environment.getProperty("enterprise.security.audit.enabled"));
		assertEquals("true", environment.getProperty("enterprise.security.audit.persistent"));
		assertEquals("true", environment.getProperty("enterprise.security.audit.async"));
		assertEquals("true", environment.getProperty("enterprise.security.policy.enabled"));
		assertEquals("true", environment.getProperty("enterprise.security.integrations.redis.enabled"));

		StandardEnvironment basicEnvironment = new StandardEnvironment();
		Map<String, Object> basicOverrides = new HashMap<>();
		basicOverrides.put("enterprise.security.preset", "basic");
		basicOverrides.put("enterprise.security.authorization.enabled", "true");
		basicOverrides.put("enterprise.security.authorization.rbac.enabled", "true");
		basicEnvironment.getPropertySources().addFirst(new MapPropertySource("explicit", basicOverrides));

		this.postProcessor.postProcessEnvironment(basicEnvironment, null);

		assertEquals("true", basicEnvironment.getProperty("enterprise.security.authorization.enabled"));
		assertEquals("true", basicEnvironment.getProperty("enterprise.security.authorization.rbac.enabled"));
		assertEquals("false", basicEnvironment.getProperty("enterprise.security.authorization.groups.enabled"));
	}

	@Test
	void repeatedProcessingIsIdempotentAndLeavesExplicitValuesIntact() {
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources().addFirst(explicit("https://keycloak.example.test"));
		environment.getPropertySources()
			.addFirst(new MapPropertySource("explicitOverride",
					Map.of("enterprise.security.authorization.enabled", "true")));

		this.postProcessor.postProcessEnvironment(environment, null);
		this.postProcessor.postProcessEnvironment(environment, null);

		long matchingSources = environment.getPropertySources()
			.stream()
			.filter(source -> PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME
				.equals(source.getName()))
			.count();
		assertEquals(1, matchingSources);
		assertEquals(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME, lastSourceName(environment));
		assertEquals("true", environment.getProperty("enterprise.security.authorization.enabled"));
		assertEquals("https://keycloak.example.test",
				environment.getProperty("enterprise.security.keycloak.server-url"));
	}

	@Test
	void presetDefaultsContainExactlyTheDocumentedFlagRows() {
		Map<String, Object> basic = PresetFeatureDefaults.defaultsFor(Preset.BASIC);
		Map<String, Object> advanced = PresetFeatureDefaults.defaultsFor(Preset.ADVANCED);
		Map<String, Object> enterprise = PresetFeatureDefaults.defaultsFor(Preset.ENTERPRISE);

		assertEquals(26, basic.size());
		assertEquals(26, advanced.size());
		assertEquals(26, enterprise.size());
		assertEquals(Boolean.TRUE, advanced.get("enterprise.security.audit.persistent"));
		assertEquals(Boolean.FALSE, advanced.get("enterprise.security.authorization.abac.enabled"));
		assertEquals(Boolean.TRUE, enterprise.get("enterprise.security.authorization.abac.enabled"));
		assertEquals(Boolean.TRUE, enterprise.get("enterprise.security.integrations.redis.enabled"));
		assertTrue(PresetFeatureDefaults.defaultsFor(Preset.BASIC)
			.entrySet()
			.stream()
			.noneMatch(entry -> entry.getKey().contains("keycloak.") || entry.getKey().endsWith(".url")));
	}

	private static String lastSourceName(StandardEnvironment environment) {
		String last = null;
		for (org.springframework.core.env.PropertySource<?> source : environment.getPropertySources()) {
			last = source.getName();
		}
		return last;
	}

	private static MapPropertySource explicit(String keycloakServerUrl) {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.keycloak.server-url", keycloakServerUrl);
		return new MapPropertySource("explicitConfig", values);
	}

}
