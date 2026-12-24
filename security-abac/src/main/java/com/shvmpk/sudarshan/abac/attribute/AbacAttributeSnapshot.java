package com.shvmpk.sudarshan.abac.attribute;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable revisioned snapshot of registered ABAC attribute definitions.
 */
public final class AbacAttributeSnapshot {

	private final long revision;

	private final Map<String, AbacAttributeDefinition> definitions;

	/**
	 * Creates a snapshot.
	 * @param revision monotonically increasing revision
	 * @param definitions registered definitions keyed by canonical name
	 */
	public AbacAttributeSnapshot(long revision, Map<String, AbacAttributeDefinition> definitions) {
		if (revision < 0) {
			throw new IllegalArgumentException("revision must not be negative");
		}
		Objects.requireNonNull(definitions, "definitions must not be null");
		Map<String, AbacAttributeDefinition> copy = new LinkedHashMap<>();
		for (Map.Entry<String, AbacAttributeDefinition> entry : definitions.entrySet()) {
			String key = Objects.requireNonNull(entry.getKey(), "definition key must not be null");
			AbacAttributeDefinition definition = Objects.requireNonNull(entry.getValue(),
					"definition must not be null");
			if (!key.equals(definition.name())) {
				throw new IllegalArgumentException("definition key must match attribute name");
			}
			copy.put(key, definition);
		}
		this.revision = revision;
		this.definitions = Collections.unmodifiableMap(copy);
	}

	public long revision() {
		return revision;
	}

	public Map<String, AbacAttributeDefinition> definitions() {
		return definitions;
	}

	/**
	 * Finds a registered definition.
	 * @param name canonical attribute name
	 * @return matching definition, or empty when unregistered
	 */
	public Optional<AbacAttributeDefinition> find(String name) {
		Objects.requireNonNull(name, "name must not be null");
		return Optional.ofNullable(this.definitions.get(name));
	}

	/**
	 * Creates an empty snapshot.
	 * @param revision snapshot revision
	 * @return empty snapshot
	 */
	public static AbacAttributeSnapshot empty(long revision) {
		return new AbacAttributeSnapshot(revision, Map.of());
	}

}
