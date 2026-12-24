package com.shvmpk.sudarshan.policy;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Defensive copying and comparison helpers for policy specifications and
 * attribute condition evaluation.
 */
final class PolicyValues {

	private PolicyValues() {
	}

	static Object freeze(Object value, String field) {
		Objects.requireNonNull(value, field + " must not be null");
		if (value instanceof String || value instanceof Boolean || value instanceof Character
				|| value instanceof Enum<?> || value instanceof Instant || value instanceof UUID
				|| value instanceof BigInteger || value instanceof BigDecimal
				|| value instanceof Byte || value instanceof Short || value instanceof Integer
				|| value instanceof Long) {
			return value;
		}
		if (value instanceof Float number) {
			if (!Float.isFinite(number)) {
				throw new IllegalArgumentException(field + " must be a finite number");
			}
			return number;
		}
		if (value instanceof Double number) {
			if (!Double.isFinite(number)) {
				throw new IllegalArgumentException(field + " must be a finite number");
			}
			return number;
		}
		if (value instanceof Map<?, ?> map) {
			Map<Object, Object> copy = new LinkedHashMap<>();
			for (Map.Entry<?, ?> entry : map.entrySet()) {
				Object key = freeze(entry.getKey(), field + " key");
				Object element = freeze(entry.getValue(), field + " element");
				if (copy.put(key, element) != null) {
					throw new IllegalArgumentException(field + " contains duplicate keys");
				}
			}
			return Collections.unmodifiableMap(copy);
		}
		if (value instanceof Set<?> set) {
			Set<Object> copy = new LinkedHashSet<>();
			for (Object element : set) {
				copy.add(freeze(element, field + " element"));
			}
			return Collections.unmodifiableSet(copy);
		}
		if (value instanceof Collection<?> collection) {
			List<Object> copy = new ArrayList<>(collection.size());
			for (Object element : collection) {
				copy.add(freeze(element, field + " element"));
			}
			return Collections.unmodifiableList(copy);
		}
		throw new IllegalArgumentException(field + " has an unsupported value type");
	}

	static Set<String> freezeTextSet(Collection<String> values, String field) {
		Objects.requireNonNull(values, field + " must not be null");
		Set<String> copy = new LinkedHashSet<>();
		for (String value : values) {
			Objects.requireNonNull(value, field + " element must not be null");
			if (value.isBlank()) {
				throw new IllegalArgumentException(field + " elements must not be blank");
			}
			if (value.length() > 512) {
				throw new IllegalArgumentException(field + " elements exceed maximum length of 512");
			}
			copy.add(value);
		}
		return Collections.unmodifiableSet(copy);
	}

	static BigDecimal decimal(Object value) {
		if (value instanceof BigDecimal decimal) {
			return decimal;
		}
		if (value instanceof BigInteger integer) {
			return new BigDecimal(integer);
		}
		if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
			return BigDecimal.valueOf(((Number) value).longValue());
		}
		if (value instanceof Float number) {
			return Float.isFinite(number) ? BigDecimal.valueOf(number.doubleValue()) : null;
		}
		if (value instanceof Double number) {
			return Double.isFinite(number) ? BigDecimal.valueOf(number) : null;
		}
		return null;
	}

	static boolean valueEquals(Object left, Object right) {
		if (left == right) {
			return true;
		}
		if (left == null || right == null) {
			return false;
		}
		BigDecimal leftNumber = decimal(left);
		BigDecimal rightNumber = decimal(right);
		if (leftNumber != null && rightNumber != null) {
			return leftNumber.compareTo(rightNumber) == 0;
		}
		if (left instanceof Collection<?> leftCollection && right instanceof Collection<?> rightCollection) {
			if (leftCollection.size() != rightCollection.size()) {
				return false;
			}
			List<Object> remaining = new ArrayList<>(rightCollection);
			for (Object leftElement : leftCollection) {
				boolean found = false;
				for (int index = 0; index < remaining.size(); index++) {
					if (valueEquals(leftElement, remaining.get(index))) {
						remaining.remove(index);
						found = true;
						break;
					}
				}
				if (!found) {
					return false;
				}
			}
			return true;
		}
		return left.equals(right);
	}

}
