package com.shvmpk.sudarshan.abac.attribute;

import java.util.Objects;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable registration describing an ABAC attribute and how it maps from a
 * source context.
 *
 * <p>{@code name} is the canonical attribute name used in conditions.
 * {@code sourceKey} is the key read from the declared source (for example a
 * validated principal attribute, request context field, environment entry, or
 * custom provider output key). No business identifiers are predefined; callers
 * register and map application attributes dynamically.</p>
 *
 * @param name canonical attribute name
 * @param category source category
 * @param valueType declared value type
 * @param sourceKey key read from the source category
 */
public record AbacAttributeDefinition(String name, AbacAttributeCategory category, AbacValueType valueType,
		String sourceKey) {

	public AbacAttributeDefinition {
		name = ImmutableData.requireToken(name, "attribute name", 255);
		category = Objects.requireNonNull(category, "attribute category must not be null");
		valueType = Objects.requireNonNull(valueType, "attribute value type must not be null");
		sourceKey = ImmutableData.requireText(sourceKey, "attribute source key", 512);
	}

	/**
	 * Creates a definition whose source key equals its canonical name.
	 * @param name canonical attribute name
	 * @param category source category
	 * @param valueType declared value type
	 * @return attribute definition
	 */
	public static AbacAttributeDefinition of(String name, AbacAttributeCategory category,
			AbacValueType valueType) {
		Objects.requireNonNull(name, "name must not be null");
		return new AbacAttributeDefinition(name, category, valueType, name);
	}

	/**
	 * Creates a definition mapping a canonical name to a different source key.
	 * @param name canonical attribute name
	 * @param category source category
	 * @param valueType declared value type
	 * @param sourceKey key read from the source category
	 * @return attribute definition
	 */
	public static AbacAttributeDefinition mapping(String name, AbacAttributeCategory category,
			AbacValueType valueType, String sourceKey) {
		return new AbacAttributeDefinition(name, category, valueType, sourceKey);
	}

	@Override
	public String toString() {
		return "AbacAttributeDefinition[name=" + name
				+ ", category=" + category
				+ ", valueType=" + valueType
				+ ", sourceKey=" + sourceKey + "]";
	}

}
