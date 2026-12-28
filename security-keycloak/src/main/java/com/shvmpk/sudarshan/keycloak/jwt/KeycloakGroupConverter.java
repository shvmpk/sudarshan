package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;

import com.shvmpk.sudarshan.authentication.jwt.JwtGroupConverter;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Extracts group memberships from the configured Keycloak group claim (default
 * {@code groups}) of a validated JWT.
 */
public final class KeycloakGroupConverter implements JwtGroupConverter {

	private final String groupsClaim;

	public KeycloakGroupConverter() {
		this(KeycloakClaimNames.GROUPS);
	}

	public KeycloakGroupConverter(String groupsClaim) {
		if (groupsClaim == null || groupsClaim.isBlank()) {
			throw new IllegalArgumentException("groupsClaim must not be blank");
		}
		this.groupsClaim = groupsClaim.trim();
	}

	@Override
	public Collection<String> convert(Jwt jwt) {
		List<String> groups = new ArrayList<>();
		Object value = jwt.getClaim(this.groupsClaim);
		if (value instanceof Collection<?> collection) {
			for (Object group : collection) {
				if (group instanceof String text && !text.isBlank()) {
					groups.add(text.trim());
				}
			}
		}
		return List.copyOf(new LinkedHashSet<>(groups));
	}

}
