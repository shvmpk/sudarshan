package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.shvmpk.sudarshan.authentication.jwt.JwtAttributeConverter;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Copies an explicit allowlist of trusted claim values into the identity
 * context attributes. Defaults to operational claims only
 * ({@code acr}, {@code amr}, {@code scope}); secrets and token strings are
 * never copied.
 */
public final class KeycloakAttributeConverter implements JwtAttributeConverter {

	private static final List<String> DEFAULT_CLAIMS = List.of("acr", "amr", "scope");

	private final List<String> claimNames;

	public KeycloakAttributeConverter() {
		this(DEFAULT_CLAIMS);
	}

	public KeycloakAttributeConverter(List<String> claimNames) {
		if (claimNames == null || claimNames.isEmpty()) {
			throw new IllegalArgumentException("claimNames must not be empty");
		}
		List<String> copy = new ArrayList<>();
		for (String claimName : claimNames) {
			if (claimName != null && !claimName.isBlank()) {
				String trimmed = claimName.trim();
				if (!copy.contains(trimmed)) {
					copy.add(trimmed);
				}
			}
		}
		if (copy.isEmpty()) {
			throw new IllegalArgumentException("claimNames must contain at least one non-blank name");
		}
		this.claimNames = List.copyOf(copy);
	}

	@Override
	public Map<String, Object> convert(Jwt jwt) {
		Map<String, Object> attributes = new LinkedHashMap<>();
		for (String claimName : this.claimNames) {
			Object value = jwt.getClaim(claimName);
			if (value instanceof String text) {
				if (!text.isBlank()) {
					attributes.put(claimName, text);
				}
			}
			else if (value instanceof Number || value instanceof Boolean) {
				attributes.put(claimName, value);
			}
			else if (value instanceof Collection<?> collection) {
				List<String> values = new ArrayList<>();
				for (Object item : collection) {
					if (item instanceof String text && !text.isBlank()) {
						values.add(text);
					}
				}
				if (!values.isEmpty()) {
					attributes.put(claimName, List.copyOf(values));
				}
			}
		}
		return attributes;
	}
}
