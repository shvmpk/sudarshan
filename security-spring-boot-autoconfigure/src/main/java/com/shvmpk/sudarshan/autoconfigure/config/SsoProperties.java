package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * SSO and single-logout settings bound from
 * {@code enterprise.security.authentication.sso.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authentication.sso")
public class SsoProperties {

	/**
	 * Enables SSO/single-logout integration managed through Keycloak. Disabled by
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
		return "SsoProperties[enabled=" + enabled + "]";
	}

}
