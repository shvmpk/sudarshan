package com.shvmpk.sudarshan.autoconfigure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Metrics feature settings bound from
 * {@code enterprise.security.observability.metrics.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.observability.metrics")
public class MetricsProperties {

	/**
	 * Enables framework Micrometer meters and metrics integration. Disabled by default;
	 * disabled features register no meters or health indicators.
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
		return "MetricsProperties[enabled=" + enabled + "]";
	}

}
