package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.Objects;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Dynamic policy management settings bound from
 * {@code enterprise.security.policy.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.policy")
public class PolicyProperties {

	/**
	 * Supported policy evaluation providers.
	 */
	public enum PolicyProvider {

		/** Framework-provided internal policy evaluation engine. */
		INTERNAL,

		/** Keycloak Authorization Services adapter. */
		KEYCLOAK,

		/** Open Policy Agent adapter; requires OPA integration to be enabled. */
		OPA,

		/** Application-provided {@code PolicyEngine} bean. */
		CUSTOM
	}

	/**
	 * Supported policy storage providers.
	 */
	public enum PolicyStorageType {

		/** Framework-owned JPA persistence backed by the configured datasource. */
		JPA,

		/** Application-provided {@code PolicyStorage} bean. */
		CUSTOM
	}

	/**
	 * Enables dynamic policy management. Disabled by default.
	 */
	private boolean enabled = false;

	/**
	 * Policy evaluation provider. Defaults to the framework-provided internal
	 * engine.
	 */
	private PolicyProvider provider = PolicyProvider.INTERNAL;

	/**
	 * Policy storage provider. Has no unsafe implicit default; required when
	 * policy management is enabled. Supported values: jpa, custom.
	 */
	@NotNull(groups = ValidationGroups.Policy.class, message = ValidationMessages.POLICY_STORAGE_REQUIRED)
	private PolicyStorageType storage;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public PolicyProvider getProvider() {
		return provider;
	}

	public void setProvider(PolicyProvider provider) {
		this.provider = Objects.requireNonNull(provider, "policy provider must not be null");
	}

	public PolicyStorageType getStorage() {
		return storage;
	}

	public void setStorage(PolicyStorageType storage) {
		this.storage = storage;
	}

	@Override
	public String toString() {
		return "PolicyProperties[enabled=" + enabled
				+ ", provider=" + provider
				+ ", storage=" + storage + "]";
	}
}
