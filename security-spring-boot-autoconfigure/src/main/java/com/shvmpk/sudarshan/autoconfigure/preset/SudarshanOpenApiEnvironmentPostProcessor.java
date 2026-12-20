package com.shvmpk.sudarshan.autoconfigure.preset;

import java.util.Map;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;

/**
 * Disables SpringDoc OpenAPI and Swagger UI endpoints by default whenever
 * {@code enterprise.security.openapi.enabled} is not explicitly {@code true}.
 *
 * <p>Inserted directly above {@code sudarshanPresetDefaults} (still below all
 * YAML, profile, environment, and command-line sources). Even if an
 * application enables SpringDoc properties directly without setting
 * {@code enterprise.security.openapi.enabled=true}, the Basic security filter
 * chain still denies access to documentation endpoints.</p>
 */
public class SudarshanOpenApiEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

	/** Dedicated low-precedence property source name. */
	public static final String OPENAPI_DEFAULTS_SOURCE_NAME = "sudarshanOpenApiDefaults";

	private static final String OPENAPI_ENABLED_PROPERTY = "enterprise.security.openapi.enabled";

	@Override
	public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
		MutablePropertySources propertySources = environment.getPropertySources();
		if (propertySources.contains(OPENAPI_DEFAULTS_SOURCE_NAME)) {
			propertySources.remove(OPENAPI_DEFAULTS_SOURCE_NAME);
		}
		boolean openApiEnabled = Binder.get(environment)
			.bind(OPENAPI_ENABLED_PROPERTY, Boolean.class)
			.orElse(false);
		if (openApiEnabled) {
			return;
		}
		MapPropertySource defaults = new MapPropertySource(OPENAPI_DEFAULTS_SOURCE_NAME, Map.of(
				"springdoc.api-docs.enabled", false,
				"springdoc.swagger-ui.enabled", false));
		if (propertySources.contains(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME)) {
			propertySources.addBefore(PresetDefaultsEnvironmentPostProcessor.PRESET_DEFAULTS_SOURCE_NAME, defaults);
		}
		else {
			propertySources.addLast(defaults);
		}
	}

	@Override
	public int getOrder() {
		return ConfigDataEnvironmentPostProcessor.ORDER + 2;
	}

}
