package com.shvmpk.sudarshan.abac;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable ABAC condition evaluated against resolved attributes.
 *
 * <p>Built-in conditions compare an attribute against literals or another
 * attribute through {@link AbacOperator}. Application-specific conditions use
 * {@link #custom(String, Map)} and a matching {@link AbacConditionEvaluator}
 * bean. Missing attributes never satisfy an ordinary comparison; they cause
 * evaluation to deny so absent providers cannot silently allow access.</p>
 */
public final class AbacCondition {

	private final AbacOperator operator;

	private final String attribute;

	private final List<AbacOperand> operands;

	private final String customType;

	private final Map<String, Object> parameters;

	private AbacCondition(AbacOperator operator, String attribute, List<AbacOperand> operands,
			String customType, Map<String, Object> parameters) {
		Objects.requireNonNull(operator, "operator must not be null");
		String normalizedAttribute = ImmutableData.requireToken(attribute, "condition attribute", 255);
		List<AbacOperand> copy = new ArrayList<>();
		if (operands != null) {
			for (AbacOperand operand : operands) {
				copy.add(Objects.requireNonNull(operand, "operand must not be null"));
			}
		}
		if (copy.size() != operator.operandCount()) {
			throw new IllegalArgumentException(
					"operator " + operator.name() + " requires " + operator.operandCount() + " operand(s)");
		}
		this.operator = operator;
		this.attribute = normalizedAttribute;
		this.operands = List.copyOf(copy);
		this.customType = null;
		this.parameters = Map.of();
	}

	private AbacCondition(String customType, Map<String, Object> parameters) {
		this.operator = null;
		this.attribute = null;
		this.operands = List.of();
		this.customType = ImmutableData.requireToken(customType, "custom condition type", 128);
		this.parameters = ImmutableData.freezeStringMap(parameters, "condition parameters", 255);
	}

	/**
	 * Creates a built-in condition.
	 * @param operator built-in operator
	 * @param attribute subject attribute name
	 * @param operands operator operands
	 * @return condition
	 */
	public static AbacCondition of(AbacOperator operator, String attribute, AbacOperand... operands) {
		Objects.requireNonNull(operands, "operands must not be null");
		return new AbacCondition(operator, attribute, Arrays.asList(operands), null, null);
	}

	/**
	 * Creates a built-in condition from an operand collection.
	 * @param operator built-in operator
	 * @param attribute subject attribute name
	 * @param operands operator operands
	 * @return condition
	 */
	public static AbacCondition of(AbacOperator operator, String attribute,
			Collection<? extends AbacOperand> operands) {
		Objects.requireNonNull(operands, "operands must not be null");
		return new AbacCondition(operator, attribute, new ArrayList<>(operands), null, null);
	}

	/**
	 * Creates an equality condition with a literal expected value.
	 * @param attribute subject attribute name
	 * @param expected expected value
	 * @return condition
	 */
	public static AbacCondition equals(String attribute, Object expected) {
		return equalsAttribute(attribute, expected);
	}

	/**
	 * Creates an equality condition with a literal expected value.
	 * @param attribute subject attribute name
	 * @param expected expected value
	 * @return condition
	 */
	public static AbacCondition equalsAttribute(String attribute, Object expected) {
		return new AbacCondition(AbacOperator.EQUALS, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates an equality condition comparing two attributes.
	 * @param attribute subject attribute name
	 * @param otherAttribute expected attribute name
	 * @return condition
	 */
	public static AbacCondition equalsToAttribute(String attribute, String otherAttribute) {
		return new AbacCondition(AbacOperator.EQUALS, attribute,
				List.of(new AbacOperand.AttributeOperand(otherAttribute)), null, null);
	}

	/**
	 * Creates an inequality condition with a literal expected value.
	 * @param attribute subject attribute name
	 * @param expected expected value
	 * @return condition
	 */
	public static AbacCondition notEquals(String attribute, Object expected) {
		return new AbacCondition(AbacOperator.NOT_EQUALS, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates an inequality condition comparing two attributes.
	 * @param attribute subject attribute name
	 * @param otherAttribute other attribute name
	 * @return condition
	 */
	public static AbacCondition notEqualsToAttribute(String attribute, String otherAttribute) {
		return new AbacCondition(AbacOperator.NOT_EQUALS, attribute,
				List.of(new AbacOperand.AttributeOperand(otherAttribute)), null, null);
	}

	/**
	 * Creates a membership condition against literal allowed values.
	 * @param attribute subject attribute name
	 * @param expected allowed values
	 * @return condition
	 */
	public static AbacCondition in(String attribute, Collection<?> expected) {
		Objects.requireNonNull(expected, "expected must not be null");
		return new AbacCondition(AbacOperator.IN, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a membership condition where allowed values come from another
	 * attribute.
	 * @param attribute subject attribute name
	 * @param collectionAttribute attribute holding allowed values
	 * @return condition
	 */
	public static AbacCondition inAttribute(String attribute, String collectionAttribute) {
		return new AbacCondition(AbacOperator.IN, attribute,
				List.of(new AbacOperand.AttributeOperand(collectionAttribute)), null, null);
	}

	/**
	 * Creates a non-membership condition against literal disallowed values.
	 * @param attribute subject attribute name
	 * @param expected disallowed values
	 * @return condition
	 */
	public static AbacCondition notIn(String attribute, Collection<?> expected) {
		Objects.requireNonNull(expected, "expected must not be null");
		return new AbacCondition(AbacOperator.NOT_IN, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a non-membership condition where disallowed values come from
	 * another attribute.
	 * @param attribute subject attribute name
	 * @param collectionAttribute attribute holding disallowed values
	 * @return condition
	 */
	public static AbacCondition notInAttribute(String attribute, String collectionAttribute) {
		return new AbacCondition(AbacOperator.NOT_IN, attribute,
				List.of(new AbacOperand.AttributeOperand(collectionAttribute)), null, null);
	}

	/**
	 * Creates a containment condition for a collection or text attribute.
	 * @param attribute subject attribute name
	 * @param expected expected element or text
	 * @return condition
	 */
	public static AbacCondition contains(String attribute, Object expected) {
		return new AbacCondition(AbacOperator.CONTAINS, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a containment condition where the expected element comes from
	 * another attribute.
	 * @param attribute subject attribute name
	 * @param elementAttribute attribute holding the expected element
	 * @return condition
	 */
	public static AbacCondition containsAttribute(String attribute, String elementAttribute) {
		return new AbacCondition(AbacOperator.CONTAINS, attribute,
				List.of(new AbacOperand.AttributeOperand(elementAttribute)), null, null);
	}

	/**
	 * Creates a prefix condition for a text attribute.
	 * @param attribute subject attribute name
	 * @param prefix expected prefix
	 * @return condition
	 */
	public static AbacCondition startsWith(String attribute, String prefix) {
		return new AbacCondition(AbacOperator.STARTS_WITH, attribute,
				List.of(new AbacOperand.LiteralOperand(prefix)), null, null);
	}

	/**
	 * Creates a suffix condition for a text attribute.
	 * @param attribute subject attribute name
	 * @param suffix expected suffix
	 * @return condition
	 */
	public static AbacCondition endsWith(String attribute, String suffix) {
		return new AbacCondition(AbacOperator.ENDS_WITH, attribute,
				List.of(new AbacOperand.LiteralOperand(suffix)), null, null);
	}

	/**
	 * Creates a strict greater-than condition for a numeric attribute.
	 * @param attribute subject attribute name
	 * @param expected numeric bound
	 * @return condition
	 */
	public static AbacCondition greaterThan(String attribute, Number expected) {
		return new AbacCondition(AbacOperator.GREATER_THAN, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a greater-than-or-equal condition for a numeric attribute.
	 * @param attribute subject attribute name
	 * @param expected numeric bound
	 * @return condition
	 */
	public static AbacCondition greaterThanOrEqual(String attribute, Number expected) {
		return new AbacCondition(AbacOperator.GREATER_THAN_OR_EQUAL, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a strict less-than condition for a numeric attribute.
	 * @param attribute subject attribute name
	 * @param expected numeric bound
	 * @return condition
	 */
	public static AbacCondition lessThan(String attribute, Number expected) {
		return new AbacCondition(AbacOperator.LESS_THAN, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a less-than-or-equal condition for a numeric attribute.
	 * @param attribute subject attribute name
	 * @param expected numeric bound
	 * @return condition
	 */
	public static AbacCondition lessThanOrEqual(String attribute, Number expected) {
		return new AbacCondition(AbacOperator.LESS_THAN_OR_EQUAL, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a condition requiring an instant attribute to be before the
	 * expected instant.
	 * @param attribute subject attribute name
	 * @param expected instant bound
	 * @return condition
	 */
	public static AbacCondition before(String attribute, Instant expected) {
		return new AbacCondition(AbacOperator.BEFORE, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a condition requiring an instant attribute to be before another
	 * attribute.
	 * @param attribute subject attribute name
	 * @param otherAttribute instant bound attribute
	 * @return condition
	 */
	public static AbacCondition beforeAttribute(String attribute, String otherAttribute) {
		return new AbacCondition(AbacOperator.BEFORE, attribute,
				List.of(new AbacOperand.AttributeOperand(otherAttribute)), null, null);
	}

	/**
	 * Creates a condition requiring an instant attribute to be after the
	 * expected instant.
	 * @param attribute subject attribute name
	 * @param expected instant bound
	 * @return condition
	 */
	public static AbacCondition after(String attribute, Instant expected) {
		return new AbacCondition(AbacOperator.AFTER, attribute,
				List.of(new AbacOperand.LiteralOperand(expected)), null, null);
	}

	/**
	 * Creates a condition requiring an instant attribute to be after another
	 * attribute.
	 * @param attribute subject attribute name
	 * @param otherAttribute instant bound attribute
	 * @return condition
	 */
	public static AbacCondition afterAttribute(String attribute, String otherAttribute) {
		return new AbacCondition(AbacOperator.AFTER, attribute,
				List.of(new AbacOperand.AttributeOperand(otherAttribute)), null, null);
	}

	/**
	 * Creates an inclusive range condition.
	 * @param attribute subject attribute name
	 * @param start inclusive lower bound
	 * @param end inclusive upper bound
	 * @return condition
	 */
	public static AbacCondition between(String attribute, Object start, Object end) {
		return new AbacCondition(AbacOperator.BETWEEN, attribute,
				List.of(new AbacOperand.LiteralOperand(start), new AbacOperand.LiteralOperand(end)), null, null);
	}

	/**
	 * Creates an existence condition.
	 * @param attribute subject attribute name
	 * @return condition
	 */
	public static AbacCondition exists(String attribute) {
		return new AbacCondition(AbacOperator.EXISTS, attribute, List.of(), null, null);
	}

	/**
	 * Creates an application-specific condition evaluated by a matching
	 * {@link AbacConditionEvaluator}.
	 * @param customType evaluator type identifier
	 * @param parameters immutable condition parameters
	 * @return custom condition
	 */
	public static AbacCondition custom(String customType, Map<String, ?> parameters) {
		Objects.requireNonNull(parameters, "parameters must not be null");
		return new AbacCondition(customType, new LinkedHashMap<>(parameters));
	}

	/**
	 * Returns the built-in operator, or empty for custom conditions.
	 * @return operator when built-in
	 */
	public java.util.Optional<AbacOperator> operator() {
		return java.util.Optional.ofNullable(this.operator);
	}

	/**
	 * Returns the subject attribute name, or empty for custom conditions.
	 * @return attribute name when built-in
	 */
	public java.util.Optional<String> attribute() {
		return java.util.Optional.ofNullable(this.attribute);
	}

	/**
	 * Returns the immutable operand list.
	 * @return operands
	 */
	public List<AbacOperand> operands() {
		return this.operands;
	}

	/**
	 * Returns the custom evaluator type, or empty for built-in conditions.
	 * @return custom evaluator type
	 */
	public java.util.Optional<String> customType() {
		return java.util.Optional.ofNullable(this.customType);
	}

	/**
	 * Returns immutable custom condition parameters.
	 * @return parameters; empty for built-in conditions
	 */
	public Map<String, Object> parameters() {
		return this.parameters;
	}

	/**
	 * Returns whether this is an application-specific custom condition.
	 * @return true when custom
	 */
	public boolean isCustom() {
		return this.customType != null;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AbacCondition that)) {
			return false;
		}
		return this.operator == that.operator
				&& Objects.equals(this.attribute, that.attribute)
				&& this.operands.equals(that.operands)
				&& Objects.equals(this.customType, that.customType)
				&& this.parameters.equals(that.parameters);
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.operator, this.attribute, this.operands, this.customType, this.parameters);
	}

	@Override
	public String toString() {
		if (this.customType != null) {
			return "AbacCondition[customType=" + this.customType + ", parameters=" + this.parameters.size() + "]";
		}
		return "AbacCondition[operator=" + this.operator + ", attribute=" + this.attribute
				+ ", operands=" + this.operands.size() + "]";
	}

}
