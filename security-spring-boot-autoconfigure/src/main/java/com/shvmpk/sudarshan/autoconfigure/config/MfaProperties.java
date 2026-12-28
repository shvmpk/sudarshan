package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Multi-factor authentication and step-up settings bound from
 * {@code enterprise.security.mfa.*}.
 *
 * <p>
 * MFA methods, enrollment, and recovery remain Keycloak-managed.
 * </p>
 */
@ConfigurationProperties(prefix = "enterprise.security.mfa")
public class MfaProperties {

	/**
	 * Enables MFA enforcement and step-up inspection using Keycloak-issued claims.
	 * Disabled by default.
	 */
	private boolean enabled = false;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	@Override
	public String toString() {
		return "MfaProperties[enabled=" + enabled + "]";
	}

}
