package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidCorsConfiguration;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Secure CORS settings bound from {@code enterprise.security.cors.*}.
 *
 * <p>
 * Origins are deny-by-default: no origin is allowed until explicitly configured. Wildcard
 * and non-origin values are invalid, including when credentials are enabled.
 * </p>
 */
@ValidCorsConfiguration(groups = ValidationGroups.Basic.class)
@ConfigurationProperties(prefix = "enterprise.security.cors")
public class CorsProperties {

	/**
	 * Enables secure CORS processing. This is a locked Basic protection and cannot be
	 * disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.CORS_ENABLED_LOCKED)
	private boolean enabled = true;

	/**
	 * Explicit allowed origins (scheme, host, and optional port). Empty by default, which
	 * denies all cross-origin requests. Wildcards are invalid.
	 */
	private List<String> allowedOrigins = new ArrayList<>();

	/**
	 * Allows credentialed cross-origin requests only for explicit origins. Defaults to
	 * {@code false} and is never combined with wildcard origins.
	 */
	private boolean allowCredentials = false;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public List<String> getAllowedOrigins() {
		return Collections.unmodifiableList(allowedOrigins);
	}

	public void setAllowedOrigins(List<String> allowedOrigins) {
		this.allowedOrigins = (allowedOrigins == null) ? new ArrayList<>() : new ArrayList<>(allowedOrigins);
	}

	public boolean isAllowCredentials() {
		return allowCredentials;
	}

	public void setAllowCredentials(boolean allowCredentials) {
		this.allowCredentials = allowCredentials;
	}

	@Override
	public String toString() {
		return "CorsProperties[enabled=" + enabled + ", allowedOriginsCount=" + allowedOrigins.size()
				+ ", allowCredentials=" + allowCredentials + "]";
	}

}
