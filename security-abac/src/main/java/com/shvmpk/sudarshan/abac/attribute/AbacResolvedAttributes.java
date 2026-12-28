package com.shvmpk.sudarshan.abac.attribute;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable attributes resolved for a single authorization request.
 *
 * <p>
 * Only attributes that were both registered and successfully resolved are present.
 * Missing attributes remain absent rather than defaulting to an empty or false value.
 * </p>
 */
public final class AbacResolvedAttributes {

	private final Map<String, Object> values;

	/**
	 * Creates resolved attributes.
	 * @param values resolved attribute values keyed by canonical name
	 */
	public AbacResolvedAttributes(Map<String, Object> values) {
		Objects.requireNonNull(values, "values must not be null");
		Map<String, Object> copy = new LinkedHashMap<>();
		for (Map.Entry<String, Object> entry : values.entrySet()) {
			copy.put(Objects.requireNonNull(entry.getKey(), "attribute name must not be null"),
					Objects.requireNonNull(entry.getValue(), "attribute value must not be null"));
		}
		this.values = Collections.unmodifiableMap(copy);
	}

	/**
	 * Finds a resolved attribute.
	 * @param name canonical attribute name
	 * @return resolved value, or empty when missing
	 */
	public Optional<Object> find(String name) {
		Objects.requireNonNull(name, "name must not be null");
		return Optional.ofNullable(this.values.get(name));
	}

	/**
	 * Returns whether an attribute resolved.
	 * @param name canonical attribute name
	 * @return true when present
	 */
	public boolean contains(String name) {
		Objects.requireNonNull(name, "name must not be null");
		return this.values.containsKey(name);
	}

	/**
	 * Returns all resolved attributes.
	 * @return immutable map of resolved values
	 */
	public Map<String, Object> asMap() {
		return this.values;
	}

}
