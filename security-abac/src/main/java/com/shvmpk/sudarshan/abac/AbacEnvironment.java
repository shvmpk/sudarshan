package com.shvmpk.sudarshan.abac;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable, trusted framework/application environment attributes available to ABAC
 * evaluation.
 *
 * <p>
 * Environment attributes are supplied by application configuration, never derived from
 * raw request or client input. Applications may override the default empty environment
 * bean when environment conditions are needed.
 * </p>
 */
public final class AbacEnvironment {

	private final Map<String, Object> attributes;

	private AbacEnvironment(Map<String, Object> attributes) {
		this.attributes = attributes;
	}

	/**
	 * Creates an environment from trusted attribute entries.
	 * @param attributes environment attributes
	 * @return immutable environment
	 */
	public static AbacEnvironment of(Map<String, ?> attributes) {
		Objects.requireNonNull(attributes, "attributes must not be null");
		Map<String, Object> frozen = ImmutableData.freezeStringMap(attributes, "environment attributes", 255);
		return new AbacEnvironment(Collections.unmodifiableMap(new LinkedHashMap<>(frozen)));
	}

	/**
	 * Returns an empty environment.
	 * @return empty environment
	 */
	public static AbacEnvironment empty() {
		return new AbacEnvironment(Map.of());
	}

	/**
	 * Finds an environment attribute.
	 * @param key environment attribute key
	 * @return value, or empty when absent
	 */
	public Optional<Object> find(String key) {
		Objects.requireNonNull(key, "key must not be null");
		return Optional.ofNullable(this.attributes.get(key));
	}

	/**
	 * Returns all environment attributes.
	 * @return immutable map
	 */
	public Map<String, Object> asMap() {
		return this.attributes;
	}

}
