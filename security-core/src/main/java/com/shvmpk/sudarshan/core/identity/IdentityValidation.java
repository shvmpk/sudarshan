package com.shvmpk.sudarshan.core.identity;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Package-private validation and defensive-copy helpers for identity models.
 */
final class IdentityValidation {

	private IdentityValidation() {
	}

	static String requireText(String value, String field, int maxLength) {
		return ImmutableData.requireText(value, field, maxLength);
	}

	static Optional<String> requireOptionalText(Optional<String> value, String field, int maxLength) {
		Objects.requireNonNull(value, field + " must not be null");
		if (value.isEmpty()) {
			return Optional.empty();
		}
		return Optional.of(ImmutableData.requireText(value.get(), field, maxLength));
	}

	static Optional<URI> requireOptionalHttpUri(Optional<URI> value, String field) {
		Objects.requireNonNull(value, field + " must not be null");
		if (value.isEmpty()) {
			return Optional.empty();
		}
		URI uri = Objects.requireNonNull(value.get(), field + " must not be null");
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || scheme == null
				|| (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) || uri.getHost() == null
				|| uri.getHost().isBlank() || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException(
					field + " must be an absolute http(s) URI without credentials or fragment");
		}
		return Optional.of(uri);
	}

	static Set<String> freezeTokens(Set<String> values, String field, int maxSize) {
		Objects.requireNonNull(values, field + " must not be null");
		if (values.size() > maxSize) {
			throw new IllegalArgumentException(field + " exceeds maximum size of " + maxSize);
		}
		Set<String> copy = new LinkedHashSet<>();
		for (String value : values) {
			copy.add(ImmutableData.requireToken(value, field + " element", 128));
		}
		return Collections.unmodifiableSet(copy);
	}

	static String requireGroupName(String value, String field) {
		String name = requireText(value, field, 255);
		if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0) {
			throw new IllegalArgumentException(field + " must not contain path separators");
		}
		return name;
	}

	static String requireGroupPath(String value, String field) {
		String path = requireText(value, field, 1024);
		if (!path.startsWith("/") || path.length() < 2 || path.endsWith("/") || path.contains("//")) {
			throw new IllegalArgumentException(field + " must be a hierarchical path starting with /");
		}
		if (path.contains("\\")) {
			throw new IllegalArgumentException(field + " must not contain escape characters");
		}
		for (String segment : path.substring(1).split("/")) {
			if (segment.isBlank() || ".".equals(segment) || "..".equals(segment)) {
				throw new IllegalArgumentException(field + " contains an invalid path segment");
			}
		}
		return path;
	}

	static Map<String, List<String>> freezeAttributes(Map<String, List<String>> attributes) {
		Objects.requireNonNull(attributes, "attributes must not be null");
		Map<String, List<String>> copy = new LinkedHashMap<>();
		for (Map.Entry<String, List<String>> entry : attributes.entrySet()) {
			String key = ImmutableData.requireText(entry.getKey(), "attribute name", 255);
			List<String> values = Objects.requireNonNull(entry.getValue(), "attribute values must not be null");
			List<String> frozenValues = new ArrayList<>(values.size());
			for (String value : values) {
				Objects.requireNonNull(value, "attribute value must not be null");
				if (value.length() > 4096) {
					throw new IllegalArgumentException("attribute value exceeds maximum length of 4096");
				}
				if (containsControlCharacter(value)) {
					throw new IllegalArgumentException("attribute value must not contain control characters");
				}
				frozenValues.add(value);
			}
			if (copy.put(key, Collections.unmodifiableList(frozenValues)) != null) {
				throw new IllegalArgumentException("duplicate attribute name: " + key);
			}
		}
		return Collections.unmodifiableMap(copy);
	}

	private static boolean containsControlCharacter(String value) {
		for (int index = 0; index < value.length(); index++) {
			if (Character.isISOControl(value.charAt(index))) {
				return true;
			}
		}
		return false;
	}

}
