package com.shvmpk.sudarshan.autoconfigure.preset;

import java.util.LinkedHashMap;
import java.util.Map;

import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;

/**
 * Contributes preset feature-flag defaults below every explicit property source.
 *
 * <p>
 * Runs after config data has loaded application YAML and profile-specific files, so the
 * selected preset and explicit overrides are visible before conditional
 * auto-configuration is evaluated. Preset defaults are inserted at the lowest precedence;
 * they never overwrite YAML, profile, environment, or command-line values.
 * </p>
 */
public class PresetDefaultsEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

	/** Dedicated lowest-precedence property source name. */
	public static final String PRESET_DEFAULTS_SOURCE_NAME = "sudarshanPresetDefaults";

	@Override
	public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
		String configuredPreset = environment.getProperty(PresetFeatureDefaults.PRESET_PROPERTY);
		Preset preset = PresetFeatureDefaults.resolvePreset(configuredPreset);
		Map<String, Object> defaults = new LinkedHashMap<>(PresetFeatureDefaults.defaultsFor(preset));
		MutablePropertySources propertySources = environment.getPropertySources();
		if (propertySources.contains(PRESET_DEFAULTS_SOURCE_NAME)) {
			propertySources.remove(PRESET_DEFAULTS_SOURCE_NAME);
		}
		propertySources.addLast(new MapPropertySource(PRESET_DEFAULTS_SOURCE_NAME, defaults));
	}

	@Override
	public int getOrder() {
		return ConfigDataEnvironmentPostProcessor.ORDER + 1;
	}

}
