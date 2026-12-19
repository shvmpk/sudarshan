package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Centralized audit logging settings bound from
 * {@code enterprise.security.audit.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.audit")
public class AuditProperties {

	/**
	 * Enables centralized security audit event handling. Disabled by default.
	 */
	private boolean enabled = false;

	/**
	 * Enables persistent audit storage. Disabled by default; requires
	 * {@code enterprise.security.audit.enabled=true} and a configured
	 * datasource/store.
	 */
	private boolean persistent = false;

	/**
	 * Enables bounded asynchronous audit processing. Disabled by default;
	 * requires {@code enterprise.security.audit.enabled=true}.
	 */
	private boolean async = false;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public boolean isPersistent() {
		return persistent;
	}

	public void setPersistent(boolean persistent) {
		this.persistent = persistent;
	}

	public boolean isAsync() {
		return async;
	}

	public void setAsync(boolean async) {
		this.async = async;
	}

	@Override
	public String toString() {
		return "AuditProperties[enabled=" + enabled
				+ ", persistent=" + persistent
				+ ", async=" + async + "]";
	}
}
