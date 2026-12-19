package com.shvmpk.sudarshan.autoconfigure.startup;

import java.util.HashMap;
import java.util.Map;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.junit.jupiter.api.Test;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Verifies sanitized translation of invalid property bindings.
 */
class SudarshanConfigurationBinderTest {

	@Test
	void invalidEnumValuesTranslateToSanitizedMessagesWithoutEchoingInput() {
		assertEnumFailure("enterprise.security.preset", "bogus-preset-secret",
				ValidationMessages.INVALID_PRESET_VALUE);
		assertEnumFailure("enterprise.security.provider.type", "bogus-provider-secret",
				ValidationMessages.INVALID_PROVIDER_TYPE_VALUE);
		assertEnumFailure("enterprise.security.multitenancy.strategy", "bogus-strategy-secret",
				ValidationMessages.INVALID_MULTITENANCY_STRATEGY_VALUE);
		assertEnumFailure("enterprise.security.multitenancy.isolation", "bogus-isolation-secret",
				ValidationMessages.INVALID_MULTITENANCY_ISOLATION_VALUE);
		assertEnumFailure("enterprise.security.policy.provider", "bogus-policy-provider-secret",
				ValidationMessages.INVALID_POLICY_PROVIDER_VALUE);
		assertEnumFailure("enterprise.security.policy.storage", "bogus-policy-storage-secret",
				ValidationMessages.INVALID_POLICY_STORAGE_VALUE);
	}

	@Test
	void invalidEnumViaEnvironmentVariableNameUsesCanonicalSanitizedMessage() {
		Map<String, Object> values = new HashMap<>();
		values.put("ENTERPRISE_SECURITY_PROVIDER_TYPE", "bogus-provider-secret");
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources()
			.addFirst(new org.springframework.core.env.SystemEnvironmentPropertySource("env", values));

		SudarshanConfigurationException exception = assertThrows(SudarshanConfigurationException.class,
				() -> SudarshanConfigurationBinder.bind(environment));

		assertEquals(ValidationMessages.INVALID_PROVIDER_TYPE_VALUE, exception.getMessage());
		assertNull(exception.getCause());
		assertFalse(exception.getMessage().contains("bogus-provider-secret"));
	}

	@Test
	void invalidNonEnumPropertyProducesGenericSanitizedMessageWithPropertyName() {
		Map<String, Object> values = new HashMap<>();
		values.put("enterprise.security.enabled", "not-a-boolean-secret");
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources().addFirst(new MapPropertySource("test", values));

		SudarshanConfigurationException exception = assertThrows(SudarshanConfigurationException.class,
				() -> SudarshanConfigurationBinder.bind(environment));

		assertEquals("Invalid value for enterprise.security.enabled; check the documented property type and "
				+ "supported values in the Sudarshan configuration reference", exception.getMessage());
		assertNull(exception.getCause());
		assertFalse(exception.getMessage().contains("not-a-boolean-secret"));
	}

	private static void assertEnumFailure(String property, String value, String expectedMessage) {
		Map<String, Object> values = new HashMap<>();
		values.put(property, value);
		StandardEnvironment environment = new StandardEnvironment();
		environment.getPropertySources().addFirst(new MapPropertySource("test", values));

		SudarshanConfigurationException exception = assertThrows(SudarshanConfigurationException.class,
				() -> SudarshanConfigurationBinder.bind(environment));

		assertEquals(expectedMessage, exception.getMessage());
		assertNull(exception.getCause(), "raw binding exceptions must not leak into the cause chain");
		assertFalse(exception.getMessage().contains(value));
	}

}
