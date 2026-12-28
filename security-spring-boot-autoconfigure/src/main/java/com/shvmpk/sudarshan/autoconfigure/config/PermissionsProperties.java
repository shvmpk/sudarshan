package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Permission-based authorization settings bound from
 * {@code enterprise.security.authorization.permissions.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization.permissions")
public class PermissionsProperties {

	/**
	 * Enables application-defined permissions and role/group mappings. Disabled by
	 * default and requires {@code enterprise.security.authorization.enabled=true}.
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
		return "PermissionsProperties[enabled=" + enabled + "]";
	}

}
