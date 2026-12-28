package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.Objects;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Root Sudarshan configuration bound from {@code enterprise.security.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security")
public class SudarshanSecurityProperties {

	/**
	 * Supported configuration presets.
	 */
	public enum Preset {

		/** Basic authenticated resource-server protections only. */
		BASIC,

		/** Basic plus standard authorization, audit, metrics, and identity management. */
		ADVANCED,

		/**
		 * Advanced plus ABAC, policy management, multi-tenancy, MFA, tracing, OPA, and
		 * Redis.
		 */
		ENTERPRISE

	}

	/**
	 * Enables the Sudarshan framework. This is a locked Basic protection and cannot be
	 * disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.FRAMEWORK_ENABLED_LOCKED)
	private boolean enabled = true;

	/**
	 * Configuration preset supplying defaults for feature flags only. Explicit feature
	 * properties override the preset.
	 */
	private Preset preset = Preset.BASIC;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public Preset getPreset() {
		return preset;
	}

	public void setPreset(Preset preset) {
		this.preset = Objects.requireNonNull(preset, "preset must not be null");
	}

	@Override
	public String toString() {
		return "SudarshanSecurityProperties[enabled=" + enabled + ", preset=" + preset + "]";
	}

}
