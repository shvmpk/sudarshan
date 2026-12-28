package com.shvmpk.sudarshan.keycloak.mfa;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Trusted MFA evidence extracted strictly from a validated Keycloak JWT.
 */
public record MfaClaimEvidence(Optional<String> acr, Set<String> amr, Optional<Instant> authTime) {

	public MfaClaimEvidence {
		acr = acr != null ? acr : Optional.empty();
		amr = (amr != null) ? Set.copyOf(amr) : Set.of();
		authTime = authTime != null ? authTime : Optional.empty();
	}

	public static MfaClaimEvidence fromClaims(Map<String, Object> claims) {
		if (claims == null || claims.isEmpty()) {
			return new MfaClaimEvidence(Optional.empty(), Set.of(), Optional.empty());
		}
		Optional<String> acr = Optional.empty();
		Object rawAcr = claims.get("acr");
		if (rawAcr instanceof String s && !s.isBlank()) {
			acr = Optional.of(s.trim());
		}
		Set<String> amr = new LinkedHashSet<>();
		Object rawAmr = claims.get("amr");
		if (rawAmr instanceof Collection<?> values) {
			for (Object v : values) {
				if (v instanceof String s && !s.isBlank()) {
					amr.add(s.trim());
				}
			}
		}
		Optional<Instant> authTime = Optional.empty();
		Object rawAuthTime = claims.get("auth_time");
		if (rawAuthTime instanceof Instant instant) {
			authTime = Optional.of(instant);
		}
		else if (rawAuthTime instanceof Number epochSeconds) {
			authTime = Optional.of(Instant.ofEpochSecond(epochSeconds.longValue()));
		}
		return new MfaClaimEvidence(acr, amr, authTime);
	}

}
