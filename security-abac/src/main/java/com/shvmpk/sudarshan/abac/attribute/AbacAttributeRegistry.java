package com.shvmpk.sudarshan.abac.attribute;

import java.util.Collection;

/**
 * Mutable registry of application-defined ABAC attributes backed by immutable versioned
 * snapshots.
 *
 * <p>
 * Implementations must apply registrations atomically, increment {@link #revision()} on
 * every effective change, and never expose partially updated definitions. Applications
 * supply all attribute names, categories, types, and mappings; none are predefined beyond
 * generic framework context attributes.
 * </p>
 */
public interface AbacAttributeRegistry {

	/**
	 * Returns the current definition revision.
	 * @return monotonically increasing revision
	 */
	long revision();

	/**
	 * Returns an immutable snapshot of current definitions.
	 * @return current snapshot
	 */
	AbacAttributeSnapshot snapshot();

	/**
	 * Registers a definition. Registering an identical definition is idempotent;
	 * registering a different definition for the same canonical name replaces it.
	 * @param definition attribute definition
	 */
	void register(AbacAttributeDefinition definition);

	/**
	 * Removes a registered definition by canonical name.
	 * @param name canonical attribute name
	 * @return true when a definition was removed
	 */
	boolean remove(String name);

	/**
	 * Registers a definition mapping a canonical name to a source key.
	 * @param name canonical attribute name
	 * @param category source category
	 * @param valueType declared value type
	 * @param sourceKey key read from the source category
	 */
	default void map(String name, AbacAttributeCategory category, AbacValueType valueType, String sourceKey) {
		register(AbacAttributeDefinition.mapping(name, category, valueType, sourceKey));
	}

	/**
	 * Replaces all definitions atomically.
	 * @param definitions complete set of definitions
	 */
	void replaceDefinitions(Collection<AbacAttributeDefinition> definitions);

}
