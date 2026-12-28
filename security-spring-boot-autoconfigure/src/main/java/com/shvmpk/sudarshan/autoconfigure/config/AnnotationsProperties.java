package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Custom authorization annotation and method-security settings bound from
 * {@code enterprise.security.authorization.annotations.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.authorization.annotations")
public class AnnotationsProperties {

	/**
	 * Enables custom authorization annotations and method security. Disabled by default
	 * and requires {@code enterprise.security.authorization.enabled=true}.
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
		return "AnnotationsProperties[enabled=" + enabled + "]";
	}

}
