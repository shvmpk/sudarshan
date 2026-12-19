package com.shvmpk.sudarshan.autoconfigure.diagnostics;

import java.nio.charset.StandardCharsets;
import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.junit.jupiter.api.Test;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.core.io.ClassPathResource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the failure analyzer reports actionable sanitized guidance and is
 * registered for Spring Boot startup failures.
 */
class SudarshanConfigurationFailureAnalyzerTest {

	private final SudarshanConfigurationFailureAnalyzer analyzer = new SudarshanConfigurationFailureAnalyzer();

	@Test
	void analyzesSanitizedConfigurationExceptionDirectlyAndWhenWrapped() {
		SudarshanConfigurationException cause = new SudarshanConfigurationException(
				List.of(ValidationMessages.FRAMEWORK_ENABLED_LOCKED,
						ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED));

		FailureAnalysis analysis = this.analyzer.analyze(cause);
		FailureAnalysis wrapped = this.analyzer.analyze(new IllegalStateException("startup failed", cause));

		assertNotNull(analysis);
		assertNotNull(wrapped);
		assertEquals(cause, analysis.getCause());
		assertEquals(cause, wrapped.getCause());
		assertTrue(analysis.getDescription().contains(ValidationMessages.FRAMEWORK_ENABLED_LOCKED));
		assertTrue(analysis.getDescription().contains(ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED));
		assertTrue(analysis.getAction().contains("docs/Configuration-Reference.md"));
		assertTrue(analysis.getAction().contains("not repeated"));
		assertNull(this.analyzer.analyze(new IllegalStateException("unrelated")));
		assertFalse(analysis.getDescription().contains("password"));
		assertFalse(analysis.getDescription().contains("secret"));
	}

	@Test
	void environmentPostProcessorAndFailureAnalyzerAreRegisteredInSpringFactories() throws Exception {
		String factories = new ClassPathResource("META-INF/spring.factories")
			.getContentAsString(StandardCharsets.UTF_8);
		assertTrue(factories.contains("org.springframework.boot.EnvironmentPostProcessor="));
		assertTrue(factories.contains(
				"com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor"));
		assertTrue(factories.contains("org.springframework.boot.diagnostics.FailureAnalyzer="));
		assertTrue(factories.contains(
				"com.shvmpk.sudarshan.autoconfigure.diagnostics.SudarshanConfigurationFailureAnalyzer"));
	}

}
