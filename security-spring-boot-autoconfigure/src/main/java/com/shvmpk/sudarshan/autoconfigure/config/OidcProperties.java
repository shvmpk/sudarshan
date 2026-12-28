package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * OIDC resource-server settings bound from
 * {@code enterprise.security.authentication.oidc.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authentication.oidc")
public class OidcProperties {

	/**
	 * Enables OIDC discovery/claim handling for validated tokens. This is a locked Basic
	 * protection and cannot be disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.OIDC_ENABLED_LOCKED)
	private boolean enabled = true;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	@Override
	public String toString() {
		return "OidcProperties[enabled=" + enabled + "]";
	}

}
