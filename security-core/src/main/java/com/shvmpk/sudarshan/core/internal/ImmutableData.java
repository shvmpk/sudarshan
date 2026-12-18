package com.shvmpk.sudarshan.core.internal;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Internal validation and defensive-copy helpers for immutable public models.
 *
 * <p>This class is not part of the public Sudarshan API and may change without
 * notice.</p>
 */
public final class ImmutableData {

	private static final String ABSENT = "must not be null";

	private ImmutableData() {
	}

	public static String requireText(String value, String field, int maxLength) {
		Objects.requireNonNull(value, field + " " + ABSENT);
		if (value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
		if (value.length() > maxLength) {
			throw new IllegalArgumentException(field + " exceeds maximum length of " + maxLength);
		}
		if (containsControlCharacter(value)) {
			throw new IllegalArgumentException(field + " must not contain control characters");
		}
		return value;
	}

	public static String requireToken(String value, String field, int maxLength) {
		requireText(value, field, maxLength);
		if (!isToken(value)) {
			throw new IllegalArgumentException(field + " contains unsupported characters");
		}
		return value;
	}

	public static Optional<String> optionalText(String value, String field, int maxLength) {
		return value == null ? Optional.empty() : Optional.of(requireText(value, field, maxLength));
	}

	public static Optional<String> optionalToken(String value, String field, int maxLength) {
		return value == null ? Optional.empty() : Optional.of(requireToken(value, field, maxLength));
	}

	public static Optional<String> requireOptionalText(Optional<String> value, String field, int maxLength) {
		Objects.requireNonNull(value, field + " " + ABSENT);
		return value.map(candidate -> requireText(candidate, field, maxLength));
	}

	public static Set<String> freezeStringSet(Collection<String> values, String field, int maxElementLength) {
		Objects.requireNonNull(values, field + " " + ABSENT);
		Set<String> copy = new LinkedHashSet<>();
		for (String value : values) {
			copy.add(requireText(value, field + " element", maxElementLength));
		}
		return Collections.unmodifiableSet(copy);
	}

	public static <E> Set<E> freezeSet(Collection<E> values, String field) {
		Objects.requireNonNull(values, field + " " + ABSENT);
		Set<E> copy = new LinkedHashSet<>();
		for (E value : values) {
			copy.add(Objects.requireNonNull(value, field + " element " + ABSENT));
		}
		return Collections.unmodifiableSet(copy);
	}

	public static Map<String, Object> freezeStringMap(Map<String, ?> values, String field, int maxKeyLength) {
		Objects.requireNonNull(values, field + " " + ABSENT);
		Map<String, Object> copy = new LinkedHashMap<>();
		for (Map.Entry<String, ?> entry : values.entrySet()) {
			String key = requireText(entry.getKey(), field + " key", maxKeyLength);
			copy.put(key, freezeValue(entry.getValue(), field + " value"));
		}
		return Collections.unmodifiableMap(copy);
	}

	public static Map<String, List<String>> freezeHeaders(Map<String, ? extends Collection<String>> headers) {
		Objects.requireNonNull(headers, "headers " + ABSENT);
		Map<String, List<String>> copy = new LinkedHashMap<>();
		for (Map.Entry<String, ? extends Collection<String>> entry : headers.entrySet()) {
			String name = requireHeaderName(entry.getKey());
			Collection<String> values = Objects.requireNonNull(entry.getValue(), "header values " + ABSENT);
			List<String> frozenValues = new ArrayList<>();
			for (String value : values) {
				Objects.requireNonNull(value, "header value " + ABSENT);
				if (containsControlCharacter(value)) {
					throw new IllegalArgumentException("header value must not contain control characters");
				}
				frozenValues.add(value);
			}
			if (copy.put(name, Collections.unmodifiableList(frozenValues)) != null) {
				throw new IllegalArgumentException("duplicate header name (names are case-insensitive): " + name);
			}
		}
		return Collections.unmodifiableMap(copy);
	}

	private static String requireHeaderName(String name) {
		Objects.requireNonNull(name, "header name " + ABSENT);
		if (name.isBlank()) {
			throw new IllegalArgumentException("header name must not be blank");
		}
		if (name.length() > 128) {
			throw new IllegalArgumentException("header name exceeds maximum length of 128");
		}
		if (containsControlCharacter(name)) {
			throw new IllegalArgumentException("header name must not contain control characters");
		}
		String normalized = name.toLowerCase(Locale.ROOT);
		for (int index = 0; index < normalized.length(); index++) {
			char character = normalized.charAt(index);
			boolean valid = (character >= 'a' && character <= 'z')
					|| (character >= '0' && character <= '9')
					|| character == '!' || character == '#' || character == '$' || character == '%'
					|| character == '&' || character == '\'' || character == '*' || character == '+'
					|| character == '-' || character == '.' || character == '^' || character == '_'
					|| character == '`' || character == '|' || character == '~';
			if (!valid) {
				throw new IllegalArgumentException("header name contains unsupported characters");
			}
		}
		return normalized;
	}

	private static Object freezeValue(Object value, String field) {
		Objects.requireNonNull(value, field + " " + ABSENT);
		if (value instanceof String || value instanceof Number || value instanceof Boolean
				|| value instanceof Character || value instanceof Enum<?> || value instanceof Instant
				|| value instanceof UUID) {
			return value;
		}
		if (value instanceof Optional<?> optional) {
			return optional.map(element -> freezeValue(element, field));
		}
		if (value instanceof Map<?, ?> map) {
			if (map.isEmpty()) {
				return Collections.emptyMap();
			}
			Map<Object, Object> copy = new LinkedHashMap<>();
			for (Map.Entry<?, ?> entry : map.entrySet()) {
				Object key = freezeValue(entry.getKey(), field + " key");
				copy.put(key, freezeValue(entry.getValue(), field + " element"));
			}
			return Collections.unmodifiableMap(copy);
		}
		if (value instanceof Set<?> set) {
			if (set.isEmpty()) {
				return Collections.emptySet();
			}
			Set<Object> copy = new LinkedHashSet<>();
			for (Object element : set) {
				copy.add(freezeValue(element, field + " element"));
			}
			return Collections.unmodifiableSet(copy);
		}
		if (value instanceof Collection<?> collection) {
			if (collection.isEmpty()) {
				return Collections.emptyList();
			}
			List<Object> copy = new ArrayList<>(collection.size());
			for (Object element : collection) {
				copy.add(freezeValue(element, field + " element"));
			}
			return Collections.unmodifiableList(copy);
		}
		return value;
	}

	private static boolean isToken(String value) {
		for (int index = 0; index < value.length(); index++) {
			char character = value.charAt(index);
			boolean valid = (character >= 'a' && character <= 'z')
					|| (character >= 'A' && character <= 'Z')
					|| (character >= '0' && character <= '9')
					|| character == '.' || character == '_' || character == ':' || character == '-';
			if (!valid) {
				return false;
			}
		}
		return true;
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
