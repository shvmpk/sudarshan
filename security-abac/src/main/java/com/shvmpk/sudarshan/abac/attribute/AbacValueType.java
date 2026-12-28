package com.shvmpk.sudarshan.abac.attribute;

import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Declared value type of a registered ABAC attribute.
 *
 * <p>
 * Resolved values are validated against the registered type and normalized to immutable
 * values before evaluation. Values of the wrong type are rejected rather than coerced, so
 * unvalidated client input cannot become a trusted attribute.
 * </p>
 */
public enum AbacValueType {

	/** Text value. */
	STRING,

	/** Finite numeric value. */
	NUMBER,

	/** Boolean value. */
	BOOLEAN,

	/** Instant value. */
	INSTANT,

	/** Set of non-blank text values. */
	STRING_SET;

	/**
	 * Validates and normalizes a resolved attribute value.
	 * @param field attribute label used in validation errors
	 * @param value raw resolved value
	 * @return normalized immutable value
	 */
	public Object normalize(String field, Object value) {
		String label = Objects.requireNonNull(field, "field must not be null");
		Objects.requireNonNull(value, label + " value must not be null");
		return switch (this) {
			case STRING -> {
				if (!(value instanceof String text)) {
					throw invalid(label, "string");
				}
				yield ImmutableData.requireText(text, label, 4096);
			}
			case NUMBER -> {
				if (!(value instanceof Number number) || isNonFinite(number)) {
					throw invalid(label, "finite number");
				}
				yield number;
			}
			case BOOLEAN -> {
				if (!(value instanceof Boolean)) {
					throw invalid(label, "boolean");
				}
				yield value;
			}
			case INSTANT -> {
				if (!(value instanceof Instant instant)) {
					throw invalid(label, "instant");
				}
				yield instant;
			}
			case STRING_SET -> {
				if (!(value instanceof Collection<?> collection)) {
					throw invalid(label, "string set");
				}
				Set<String> normalized = new LinkedHashSet<>();
				for (Object item : collection) {
					if (!(item instanceof String text)) {
						throw invalid(label, "string set");
					}
					normalized.add(ImmutableData.requireText(text, label + " element", 512));
				}
				yield Collections.unmodifiableSet(normalized);
			}
		};
	}

	private static boolean isNonFinite(Number number) {
		if (number instanceof Double doubleValue) {
			return doubleValue.isNaN() || doubleValue.isInfinite();
		}
		if (number instanceof Float floatValue) {
			return floatValue.isNaN() || floatValue.isInfinite();
		}
		return false;
	}

	private static IllegalArgumentException invalid(String field, String expected) {
		return new IllegalArgumentException(field + " must be a " + expected);
	}

}
