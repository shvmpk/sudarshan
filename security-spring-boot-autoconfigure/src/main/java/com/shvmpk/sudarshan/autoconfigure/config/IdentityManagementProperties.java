package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Keycloak-backed identity management settings bound from
 * {@code enterprise.security.identity-management.*}.
 *
 * <p>
 * Enabling this feature also requires the Keycloak Admin REST settings under
 * {@code enterprise.security.keycloak.admin.*}.
 * </p>
 */
@ConfigurationProperties(prefix = "enterprise.security.identity-management")
public class IdentityManagementProperties {

	/**
	 * Enables Keycloak-backed user, role, and group administration. Disabled by default.
	 * When enabled, the Keycloak Admin REST settings under
	 * {@code enterprise.security.keycloak.admin.*} become required.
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
		return "IdentityManagementProperties[enabled=" + enabled + "]";
	}

}
