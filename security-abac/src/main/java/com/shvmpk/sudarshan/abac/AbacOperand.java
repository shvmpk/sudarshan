package com.shvmpk.sudarshan.abac;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable operand used by an ABAC condition.
 *
 * <p>
 * An operand either references a registered attribute by canonical name or carries an
 * application-supplied literal. Literal values are defensively frozen and never come from
 * unvalidated client input unless the application has validated them first.
 * </p>
 */
public sealed interface AbacOperand permits AbacOperand.AttributeOperand, AbacOperand.LiteralOperand {

	/**
	 * Creates an attribute reference operand.
	 * @param name canonical attribute name
	 * @return attribute operand
	 */
	static AttributeOperand attribute(String name) {
		return new AttributeOperand(name);
	}

	/**
	 * Creates a literal operand.
	 * @param value non-null literal value
	 * @return literal operand
	 */
	static LiteralOperand literal(Object value) {
		return new LiteralOperand(value);
	}

	/**
	 * Reference to a registered attribute.
	 *
	 * @param name canonical attribute name
	 */
	record AttributeOperand(String name) implements AbacOperand {

		public AttributeOperand {
			name = ImmutableData.requireToken(name, "attribute name", 255);
		}

		@Override
		public String toString() {
			return "AttributeOperand[name=" + name + "]";
		}

	}

	/**
	 * Application-supplied literal value.
	 *
	 * @param value immutable literal value
	 */
	record LiteralOperand(Object value) implements AbacOperand {

		public LiteralOperand {
			value = freezeLiteral(value);
		}

		@Override
		public String toString() {
			return "LiteralOperand[type=" + value.getClass().getSimpleName() + "]";
		}

		private static Object freezeLiteral(Object value) {
			Objects.requireNonNull(value, "literal value must not be null");
			if (value instanceof String || value instanceof Number || value instanceof Boolean
					|| value instanceof Character || value instanceof Enum<?> || value instanceof java.time.Instant
					|| value instanceof java.util.UUID) {
				return value;
			}
			if (value instanceof Map<?, ?> map) {
				Map<Object, Object> copy = new LinkedHashMap<>();
				for (Map.Entry<?, ?> entry : map.entrySet()) {
					copy.put(freezeLiteral(entry.getKey()), freezeLiteral(entry.getValue()));
				}
				return Collections.unmodifiableMap(copy);
			}
			if (value instanceof Set<?> set) {
				Set<Object> copy = new LinkedHashSet<>();
				for (Object element : set) {
					copy.add(freezeLiteral(element));
				}
				return Collections.unmodifiableSet(copy);
			}
			if (value instanceof Collection<?> collection) {
				List<Object> copy = new ArrayList<>(collection.size());
				for (Object element : collection) {
					copy.add(freezeLiteral(element));
				}
				return Collections.unmodifiableList(copy);
			}
			return value;
		}

	}

}
