package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * OAuth2 resource-server settings bound from
 * {@code enterprise.security.authentication.oauth2.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authentication.oauth2")
public class OAuth2Properties {

	/**
	 * Enables OAuth2 bearer-token processing and validation. This is a locked Basic
	 * protection and cannot be disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.OAUTH2_ENABLED_LOCKED)
	private boolean enabled = true;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	@Override
	public String toString() {
		return "OAuth2Properties[enabled=" + enabled + "]";
	}

}
