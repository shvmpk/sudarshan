package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Group-based authorization settings bound from
 * {@code enterprise.security.authorization.groups.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization.groups")
public class GroupsProperties {

	/**
	 * Enables group membership and group-based authorization. Disabled by default and
	 * requires {@code enterprise.security.authorization.enabled=true}.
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
		return "GroupsProperties[enabled=" + enabled + "]";
	}

}
