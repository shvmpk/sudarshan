package com.shvmpk.sudarshan.keycloak.session;

import java.time.Duration;
import java.util.Objects;

/**
 * Configurable session timeout and concurrency policy applied when integrating with
 * Keycloak sessions. No custom token store is created.
 */
public record SessionPolicyConfig(Duration idleTimeout, Duration maxLifespan, int maxConcurrentSessions,
		boolean revokeRefreshTokenOnLogout, boolean singleLogoutEnabled) {

	public SessionPolicyConfig {
		Objects.requireNonNull(idleTimeout, "idleTimeout must not be null");
		Objects.requireNonNull(maxLifespan, "maxLifespan must not be null");
		if (idleTimeout.isZero() || idleTimeout.isNegative()) {
			throw new IllegalArgumentException("idleTimeout must be positive");
		}
		if (maxLifespan.isZero() || maxLifespan.isNegative()) {
			throw new IllegalArgumentException("maxLifespan must be positive");
		}
		if (idleTimeout.compareTo(maxLifespan) > 0) {
			throw new IllegalArgumentException("idleTimeout must not exceed maxLifespan");
		}
		if (maxConcurrentSessions < 0) {
			throw new IllegalArgumentException("maxConcurrentSessions must not be negative");
		}
	}

	public static SessionPolicyConfig defaults() {
		return new SessionPolicyConfig(Duration.ofMinutes(30), Duration.ofHours(8), 5, true, true);
	}

}
