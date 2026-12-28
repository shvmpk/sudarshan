package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Attribute-based access control settings bound from
 * {@code enterprise.security.authorization.abac.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization.abac")
public class AbacProperties {

	/**
	 * Enables ABAC attribute providers and evaluation. Disabled by default and requires
	 * {@code enterprise.security.authorization.enabled=true}.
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
		return "AbacProperties[enabled=" + enabled + "]";
	}

}
