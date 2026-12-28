package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Authorization subsystem parent switch bound from
 * {@code enterprise.security.authorization.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization")
public class AuthorizationProperties {

	/**
	 * Master switch for the authorization subsystem. Disabled by default; any enabled
	 * authorization sub-feature requires this property to be enabled.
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
		return "AuthorizationProperties[enabled=" + enabled + "]";
	}

}
