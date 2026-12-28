package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Identity-federation settings bound from
 * {@code enterprise.security.authentication.federation.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authentication.federation")
public class FederationProperties {

	/**
	 * Enables identity-federation integration managed through Keycloak. Disabled by
	 * default.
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
		return "FederationProperties[enabled=" + enabled + "]";
	}

}
