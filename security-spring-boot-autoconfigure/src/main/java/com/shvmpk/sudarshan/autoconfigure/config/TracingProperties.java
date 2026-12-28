package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Distributed tracing feature settings bound from
 * {@code enterprise.security.observability.tracing.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.observability.tracing")
public class TracingProperties {

	/**
	 * Enables framework Micrometer Tracing integration. Disabled by default; disabled
	 * tracing registers no tracing bridges or exporters.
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
		return "TracingProperties[enabled=" + enabled + "]";
	}

}
