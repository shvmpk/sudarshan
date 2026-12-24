package com.shvmpk.sudarshan.policy;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable attribute condition used by policy rules.
 *
 * <p>Conditions compare a resolved trusted attribute value against literal
 * operands. Missing attributes, invalid value types, and malformed operands
 * fail evaluation so policy errors deny rather than allow access.</p>
 */
public final class PolicyAttributeCondition {

	private static final Set<String> ALLOWED_FIELDS = Set.of("attribute", "operator", "operands");

	private final String attribute;

	private final PolicyAttributeOperator operator;

	private final List<Object> operands;

	private PolicyAttributeCondition(PolicyAttributeOperator operator, String attribute,
			Collection<?> operands) {
		this.operator = Objects.requireNonNull(operator, "operator must not be null");
		this.attribute = ImmutableData.requireToken(attribute, "condition attribute", 255);
		Objects.requireNonNull(operands, "operands must not be null");
		List<Object> frozen = new ArrayList<>(operands.size());
		for (Object operand : operands) {
			frozen.add(PolicyValues.freeze(operand, "condition operand"));
		}
		if (frozen.size() != operator.operandCount()) {
			throw new IllegalArgumentException(
					"operator " + operator.name() + " requires " + operator.operandCount() + " operand(s)");
		}
		validateOperands(operator, frozen);
		this.operands = List.copyOf(frozen);
	}

	private static void validateOperands(PolicyAttributeOperator operator, List<Object> operands) {
		switch (operator) {
			case EXISTS -> {
			}
			case BEFORE, AFTER -> {
				if (!(operands.get(0) instanceof Instant)) {
					throw new IllegalArgumentException(
							operator.name() + " requires an ISO-8601 instant operand");
				}
			}
			case BETWEEN -> {
				Object lower = operands.get(0);
				Object upper = operands.get(1);
				boolean instants = lower instanceof Instant && upper instanceof Instant;
				boolean numbers = PolicyValues.decimal(lower) != null && PolicyValues.decimal(upper) != null;
				if (!instants && !numbers) {
					throw new IllegalArgumentException(
							"BETWEEN requires two finite numbers or two ISO-8601 instants");
				}
			}
			case GREATER_THAN, GREATER_THAN_OR_EQUAL, LESS_THAN, LESS_THAN_OR_EQUAL -> {
				if (PolicyValues.decimal(operands.get(0)) == null) {
					throw new IllegalArgumentException(operator.name() + " requires a finite number operand");
				}
			}
			case STARTS_WITH, ENDS_WITH -> {
				if (!(operands.get(0) instanceof String)) {
					throw new IllegalArgumentException(operator.name() + " requires a text operand");
				}
			}
			case IN, NOT_IN -> {
				if (!(operands.get(0) instanceof Collection<?>)) {
					throw new IllegalArgumentException(operator.name() + " requires a collection operand");
				}
			}
			case EQUALS, NOT_EQUALS, CONTAINS -> {
			}
		}
	}

	public static PolicyAttributeCondition of(PolicyAttributeOperator operator, String attribute,
			Object... operands) {
		Objects.requireNonNull(operands, "operands must not be null");
		return new PolicyAttributeCondition(operator, attribute, Arrays.asList(operands));
	}

	public static PolicyAttributeCondition of(PolicyAttributeOperator operator, String attribute,
			Collection<?> operands) {
		return new PolicyAttributeCondition(operator, attribute, operands);
	}

	public static PolicyAttributeCondition exists(String attribute) {
		return new PolicyAttributeCondition(PolicyAttributeOperator.EXISTS, attribute, List.of());
	}

	public static PolicyAttributeCondition equals(String attribute, Object expected) {
		return of(PolicyAttributeOperator.EQUALS, attribute, expected);
	}

	public static PolicyAttributeCondition notEquals(String attribute, Object expected) {
		return of(PolicyAttributeOperator.NOT_EQUALS, attribute, expected);
	}

	public static PolicyAttributeCondition in(String attribute, Collection<?> expected) {
		return of(PolicyAttributeOperator.IN, attribute, (Object) expected);
	}

	public static PolicyAttributeCondition notIn(String attribute, Collection<?> expected) {
		return of(PolicyAttributeOperator.NOT_IN, attribute, (Object) expected);
	}

	public static PolicyAttributeCondition contains(String attribute, Object expected) {
		return of(PolicyAttributeOperator.CONTAINS, attribute, expected);
	}

	public static PolicyAttributeCondition startsWith(String attribute, String prefix) {
		return of(PolicyAttributeOperator.STARTS_WITH, attribute, prefix);
	}

	public static PolicyAttributeCondition endsWith(String attribute, String suffix) {
		return of(PolicyAttributeOperator.ENDS_WITH, attribute, suffix);
	}

	public static PolicyAttributeCondition greaterThan(String attribute, Number expected) {
		return of(PolicyAttributeOperator.GREATER_THAN, attribute, expected);
	}

	public static PolicyAttributeCondition greaterThanOrEqual(String attribute, Number expected) {
		return of(PolicyAttributeOperator.GREATER_THAN_OR_EQUAL, attribute, expected);
	}

	public static PolicyAttributeCondition lessThan(String attribute, Number expected) {
		return of(PolicyAttributeOperator.LESS_THAN, attribute, expected);
	}

	public static PolicyAttributeCondition lessThanOrEqual(String attribute, Number expected) {
		return of(PolicyAttributeOperator.LESS_THAN_OR_EQUAL, attribute, expected);
	}

	public static PolicyAttributeCondition before(String attribute, Instant expected) {
		return of(PolicyAttributeOperator.BEFORE, attribute, expected);
	}

	public static PolicyAttributeCondition after(String attribute, Instant expected) {
		return of(PolicyAttributeOperator.AFTER, attribute, expected);
	}

	public static PolicyAttributeCondition between(String attribute, Number lower, Number upper) {
		return of(PolicyAttributeOperator.BETWEEN, attribute, lower, upper);
	}

	public static PolicyAttributeCondition between(String attribute, Instant lower, Instant upper) {
		return of(PolicyAttributeOperator.BETWEEN, attribute, lower, upper);
	}

	static PolicyAttributeCondition fromMap(Object raw, String field) {
		if (!(raw instanceof Map<?, ?> map)) {
			throw invalid(field + " must be an object");
		}
		for (Object key : map.keySet()) {
			if (!(key instanceof String name) || !ALLOWED_FIELDS.contains(name)) {
				throw invalid(field + " contains unsupported condition fields");
			}
		}
		Object attributeValue = map.get("attribute");
		if (!(attributeValue instanceof String attribute)) {
			throw invalid(field + ".attribute must be a non-blank string");
		}
		Object operatorValue = map.get("operator");
		if (!(operatorValue instanceof String operatorName)) {
			throw invalid(field + ".operator must be a supported operator name");
		}
		PolicyAttributeOperator operator;
		try {
			operator = PolicyAttributeOperator.valueOf(operatorName);
		}
		catch (IllegalArgumentException failure) {
			throw invalid(field + ".operator must be a supported operator name");
		}
		List<Object> operands = new ArrayList<>();
		Object operandsValue = map.get("operands");
		if (operandsValue != null) {
			if (!(operandsValue instanceof List<?> list)) {
				throw invalid(field + ".operands must be a list");
			}
			operands.addAll(list);
		}
		List<Object> normalized = normalizeOperands(operator, operands, field);
		try {
			return new PolicyAttributeCondition(operator, attribute, normalized);
		}
		catch (IllegalArgumentException failure) {
			throw invalid(field + " has an invalid condition: " + failure.getMessage());
		}
	}

	private static List<Object> normalizeOperands(PolicyAttributeOperator operator, List<Object> operands,
			String field) {
		if (operator == PolicyAttributeOperator.BEFORE || operator == PolicyAttributeOperator.AFTER) {
			if (operands.size() == 1 && operands.get(0) instanceof String text) {
				try {
					return List.of(Instant.parse(text));
				}
				catch (DateTimeParseException failure) {
					throw invalid(field + " requires an ISO-8601 instant operand");
				}
			}
		}
		if (operator == PolicyAttributeOperator.BETWEEN && operands.size() == 2
				&& operands.get(0) instanceof String lower && operands.get(1) instanceof String upper) {
			try {
				return List.of(Instant.parse(lower), Instant.parse(upper));
			}
			catch (DateTimeParseException failure) {
				throw invalid(field + " requires two ISO-8601 instant operands");
			}
		}
		return operands;
	}

	Map<String, Object> toMap() {
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("attribute", this.attribute);
		map.put("operator", this.operator.name());
		if (!this.operands.isEmpty()) {
			map.put("operands", List.copyOf(this.operands));
		}
		return Collections.unmodifiableMap(map);
	}

	public String attribute() {
		return this.attribute;
	}

	public PolicyAttributeOperator operator() {
		return this.operator;
	}

	public List<Object> operands() {
		return this.operands;
	}

	boolean testValue(Object value) {
		Objects.requireNonNull(value, "attribute value must not be null");
		return switch (this.operator) {
			case EXISTS -> true;
			case EQUALS -> PolicyValues.valueEquals(value, this.operands.get(0));
			case NOT_EQUALS -> !PolicyValues.valueEquals(value, this.operands.get(0));
			case IN -> membership(value, (Collection<?>) this.operands.get(0));
			case NOT_IN -> !membership(value, (Collection<?>) this.operands.get(0));
			case CONTAINS -> contains(value, this.operands.get(0));
			case STARTS_WITH -> textCheck(value, this.operands.get(0), true);
			case ENDS_WITH -> textCheck(value, this.operands.get(0), false);
			case GREATER_THAN, GREATER_THAN_OR_EQUAL, LESS_THAN, LESS_THAN_OR_EQUAL -> numericCompare(
					this.operator, value, this.operands.get(0));
			case BEFORE, AFTER -> instantCompare(this.operator, value, this.operands.get(0));
			case BETWEEN -> between(value, this.operands.get(0), this.operands.get(1));
		};
	}

	private static boolean membership(Object value, Collection<?> expected) {
		for (Object candidate : expected) {
			if (PolicyValues.valueEquals(value, candidate)) {
				return true;
			}
		}
		return false;
	}

	private static boolean contains(Object value, Object expected) {
		if (value instanceof String text) {
			if (!(expected instanceof String part)) {
				throw new IllegalArgumentException("text containment requires a text operand");
			}
			return text.contains(part);
		}
		if (value instanceof Collection<?> collection) {
			return membership(expected, collection);
		}
		throw new IllegalArgumentException("CONTAINS requires a text or collection attribute");
	}

	private static boolean textCheck(Object value, Object expected, boolean prefix) {
		if (!(value instanceof String text) || !(expected instanceof String part)) {
			throw new IllegalArgumentException("text operator requires text values");
		}
		return prefix ? text.startsWith(part) : text.endsWith(part);
	}

	private static boolean numericCompare(PolicyAttributeOperator operator, Object value, Object expected) {
		BigDecimal left = PolicyValues.decimal(value);
		BigDecimal right = PolicyValues.decimal(expected);
		if (left == null || right == null) {
			throw new IllegalArgumentException("numeric operator requires finite numbers");
		}
		int comparison = left.compareTo(right);
		return switch (operator) {
			case GREATER_THAN -> comparison > 0;
			case GREATER_THAN_OR_EQUAL -> comparison >= 0;
			case LESS_THAN -> comparison < 0;
			case LESS_THAN_OR_EQUAL -> comparison <= 0;
			default -> throw new IllegalArgumentException("operator is not a numeric comparison");
		};
	}

	private static boolean instantCompare(PolicyAttributeOperator operator, Object value, Object expected) {
		if (!(value instanceof Instant left) || !(expected instanceof Instant right)) {
			throw new IllegalArgumentException("instant operator requires instant values");
		}
		return switch (operator) {
			case BEFORE -> left.isBefore(right);
			case AFTER -> left.isAfter(right);
			default -> throw new IllegalArgumentException("operator is not an instant comparison");
		};
	}

	private static boolean between(Object value, Object lower, Object upper) {
		if (value instanceof Instant left && lower instanceof Instant start && upper instanceof Instant end) {
			return left.compareTo(start) >= 0 && left.compareTo(end) <= 0;
		}
		BigDecimal left = PolicyValues.decimal(value);
		BigDecimal start = PolicyValues.decimal(lower);
		BigDecimal end = PolicyValues.decimal(upper);
		if (left == null || start == null || end == null) {
			throw new IllegalArgumentException("BETWEEN requires matching number or instant values");
		}
		return left.compareTo(start) >= 0 && left.compareTo(end) <= 0;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof PolicyAttributeCondition that)) {
			return false;
		}
		return this.operator == that.operator && this.attribute.equals(that.attribute)
				&& this.operands.equals(that.operands);
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.operator, this.attribute, this.operands);
	}

	@Override
	public String toString() {
		return "PolicyAttributeCondition[operator=" + this.operator + ", attribute=" + this.attribute
				+ ", operands=" + this.operands.size() + "]";
	}

	private static PolicyValidationException invalid(String message) {
		return new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID, message);
	}

}
