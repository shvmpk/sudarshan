package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Role-based access control settings bound from
 * {@code enterprise.security.authorization.rbac.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization.rbac")
public class RbacProperties {

	/**
	 * Enables RBAC evaluation and role hierarchy support. Disabled by default and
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
		return "RbacProperties[enabled=" + enabled + "]";
	}

}
