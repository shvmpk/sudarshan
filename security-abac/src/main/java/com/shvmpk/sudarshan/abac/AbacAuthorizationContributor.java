package com.shvmpk.sudarshan.abac;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolutionException;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolver;
import com.shvmpk.sudarshan.abac.attribute.AbacResolvedAttributes;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * ABAC {@link AuthorizationContributor} evaluating requests carrying
 * {@link AbacRequirement}s through a resolved attribute context.
 *
 * <p>Requests without ABAC requirements abstain. Applicable requirements
 * resolve registered attributes from trusted context and evaluate built-in or
 * custom conditions; missing attributes, invalid values, unavailable
 * evaluators, provider/ownership failures, and unsatisfied conditions all deny
 * explicitly so they never abstain into an allow.</p>
 */
public final class AbacAuthorizationContributor implements AuthorizationContributor {

	private final AbacAttributeResolver resolver;

	private final Map<String, AbacConditionEvaluator> customEvaluators;

	/**
	 * Creates a contributor with no custom condition evaluators.
	 * @param resolver attribute resolver
	 */
	public AbacAuthorizationContributor(AbacAttributeResolver resolver) {
		this(resolver, List.of());
	}

	/**
	 * Creates a contributor with custom condition evaluators registered by
	 * type.
	 * @param resolver attribute resolver
	 * @param customEvaluators custom condition evaluators
	 */
	public AbacAuthorizationContributor(AbacAttributeResolver resolver,
			Collection<? extends AbacConditionEvaluator> customEvaluators) {
		this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
		Objects.requireNonNull(customEvaluators, "customEvaluators must not be null");
		Map<String, AbacConditionEvaluator> evaluatorMap = new LinkedHashMap<>();
		for (AbacConditionEvaluator evaluator : customEvaluators) {
			AbacConditionEvaluator nonNull = Objects.requireNonNull(evaluator,
					"condition evaluator must not be null");
			String type = ImmutableData.requireToken(nonNull.type(), "condition evaluator type", 128);
			if (evaluatorMap.putIfAbsent(type, nonNull) != null) {
				throw new IllegalArgumentException("duplicate condition evaluator type: " + type);
			}
		}
		this.customEvaluators = Collections.unmodifiableMap(evaluatorMap);
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			List<AbacRequirement> requirements = AbacAuthorizationAttributes.requirements(request);
			if (requirements.isEmpty()) {
				return AuthorizationDecision.abstain(AbacReasonCodes.REQUIREMENT_NOT_APPLICABLE);
			}
			AbacResolvedAttributes attributes;
			try {
				attributes = this.resolver.resolve(request);
				if (attributes == null) {
					return AuthorizationDecision.deny(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED);
				}
			}
			catch (AbacAttributeResolutionException failure) {
				return AuthorizationDecision.deny(sanitizeResolutionReason(failure.reasonCode()));
			}
			catch (RuntimeException failure) {
				return AuthorizationDecision.deny(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED);
			}
			AbacEvaluationContext context = new AbacEvaluationContext(request, attributes);
			for (AbacRequirement requirement : requirements) {
				for (AbacCondition condition : requirement.conditions()) {
					ConditionResult result = evaluateCondition(condition, context);
					switch (result) {
						case MATCH -> {
						}
						case NO_MATCH -> {
							return AuthorizationDecision.deny(AbacReasonCodes.CONDITION_NOT_SATISFIED);
						}
						case MISSING -> {
							return AuthorizationDecision.deny(AbacReasonCodes.ATTRIBUTE_MISSING);
						}
						case INVALID -> {
							return AuthorizationDecision.deny(AbacReasonCodes.ATTRIBUTE_INVALID);
						}
						case EVALUATOR_MISSING -> {
							return AuthorizationDecision.deny(AbacReasonCodes.EVALUATOR_UNAVAILABLE);
						}
						case FAILED -> {
							return AuthorizationDecision.deny(AbacReasonCodes.EVALUATION_FAILED);
						}
					}
				}
			}
			return AuthorizationDecision.allow(AbacReasonCodes.REQUIREMENT_SATISFIED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(AbacReasonCodes.EVALUATION_FAILED);
		}
	}

	private static String sanitizeResolutionReason(String reasonCode) {
		if (AbacReasonCodes.ATTRIBUTE_INVALID.equals(reasonCode)) {
			return AbacReasonCodes.ATTRIBUTE_INVALID;
		}
		if (AbacReasonCodes.PROVIDER_FAILED.equals(reasonCode)) {
			return AbacReasonCodes.PROVIDER_FAILED;
		}
		if (AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED.equals(reasonCode)) {
			return AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED;
		}
		return AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED;
	}

	private ConditionResult evaluateCondition(AbacCondition condition, AbacEvaluationContext context) {
		if (condition.isCustom()) {
			String type = condition.customType().orElseThrow();
			AbacConditionEvaluator evaluator = this.customEvaluators.get(type);
			if (evaluator == null) {
				return ConditionResult.EVALUATOR_MISSING;
			}
			try {
				return evaluator.evaluate(condition, context) ? ConditionResult.MATCH : ConditionResult.NO_MATCH;
			}
			catch (RuntimeException failure) {
				return ConditionResult.FAILED;
			}
		}
		AbacOperator operator = condition.operator().orElseThrow();
		String attribute = condition.attribute().orElseThrow();
		if (operator == AbacOperator.EXISTS) {
			return context.attributes().contains(attribute) ? ConditionResult.MATCH : ConditionResult.NO_MATCH;
		}
		if (!context.attributes().contains(attribute)) {
			return ConditionResult.MISSING;
		}
		Object subject = context.attributes().find(attribute).orElseThrow();
		List<Object> operands = new ArrayList<>(condition.operands().size());
		for (AbacOperand operand : condition.operands()) {
			if (operand instanceof AbacOperand.AttributeOperand attributeOperand) {
				if (!context.attributes().contains(attributeOperand.name())) {
					return ConditionResult.MISSING;
				}
				operands.add(context.attributes().find(attributeOperand.name()).orElseThrow());
			}
			else if (operand instanceof AbacOperand.LiteralOperand literalOperand) {
				operands.add(literalOperand.value());
			}
			else {
				return ConditionResult.INVALID;
			}
		}
		return applyOperator(operator, subject, operands);
	}

	private static ConditionResult applyOperator(AbacOperator operator, Object subject, List<Object> operands) {
		return switch (operator) {
			case EQUALS -> booleanResult(valueEquals(subject, operands.get(0)));
			case NOT_EQUALS -> booleanResult(!valueEquals(subject, operands.get(0)));
			case IN, NOT_IN -> membership(operator, subject, operands.get(0));
			case CONTAINS -> contains(subject, operands.get(0));
			case STARTS_WITH -> textCheck(subject, operands.get(0), true);
			case ENDS_WITH -> textCheck(subject, operands.get(0), false);
			case GREATER_THAN, GREATER_THAN_OR_EQUAL, LESS_THAN, LESS_THAN_OR_EQUAL -> numericCompare(operator,
					subject, operands.get(0));
			case BEFORE, AFTER -> instantCompare(operator, subject, operands.get(0));
			case BETWEEN -> between(subject, operands.get(0), operands.get(1));
			case EXISTS -> booleanResult(true);
		};
	}

	private static ConditionResult membership(AbacOperator operator, Object subject, Object allowed) {
		if (!(allowed instanceof Collection<?> collection)) {
			return ConditionResult.INVALID;
		}
		boolean found = false;
		for (Object candidate : collection) {
			if (valueEquals(subject, candidate)) {
				found = true;
				break;
			}
		}
		return booleanResult(operator == AbacOperator.IN ? found : !found);
	}

	private static ConditionResult contains(Object subject, Object expected) {
		if (subject instanceof String text) {
			if (!(expected instanceof String part)) {
				return ConditionResult.INVALID;
			}
			return booleanResult(text.contains(part));
		}
		if (subject instanceof Collection<?> collection) {
			for (Object element : collection) {
				if (valueEquals(element, expected)) {
					return ConditionResult.MATCH;
				}
			}
			return ConditionResult.NO_MATCH;
		}
		return ConditionResult.INVALID;
	}

	private static ConditionResult textCheck(Object subject, Object expected, boolean prefix) {
		if (!(subject instanceof String text) || !(expected instanceof String part)) {
			return ConditionResult.INVALID;
		}
		return booleanResult(prefix ? text.startsWith(part) : text.endsWith(part));
	}

	private static ConditionResult numericCompare(AbacOperator operator, Object subject, Object expected) {
		BigDecimal left = toBigDecimal(subject);
		BigDecimal right = toBigDecimal(expected);
		if (left == null || right == null) {
			return ConditionResult.INVALID;
		}
		int comparison = left.compareTo(right);
		return switch (operator) {
			case GREATER_THAN -> booleanResult(comparison > 0);
			case GREATER_THAN_OR_EQUAL -> booleanResult(comparison >= 0);
			case LESS_THAN -> booleanResult(comparison < 0);
			case LESS_THAN_OR_EQUAL -> booleanResult(comparison <= 0);
			default -> ConditionResult.INVALID;
		};
	}

	private static ConditionResult instantCompare(AbacOperator operator, Object subject, Object expected) {
		if (!(subject instanceof Instant left) || !(expected instanceof Instant right)) {
			return ConditionResult.INVALID;
		}
		return booleanResult(operator == AbacOperator.BEFORE ? left.isBefore(right) : left.isAfter(right));
	}

	private static ConditionResult between(Object subject, Object start, Object end) {
		if (subject instanceof Instant left && start instanceof Instant lower && end instanceof Instant upper) {
			return booleanResult(!left.isBefore(lower) && !left.isAfter(upper));
		}
		BigDecimal left = toBigDecimal(subject);
		BigDecimal lower = toBigDecimal(start);
		BigDecimal upper = toBigDecimal(end);
		if (left == null || lower == null || upper == null) {
			return ConditionResult.INVALID;
		}
		return booleanResult(left.compareTo(lower) >= 0 && left.compareTo(upper) <= 0);
	}

	private static ConditionResult booleanResult(boolean value) {
		return value ? ConditionResult.MATCH : ConditionResult.NO_MATCH;
	}

	private static boolean valueEquals(Object left, Object right) {
		if (left == right) {
			return true;
		}
		if (left == null || right == null) {
			return false;
		}
		if (left instanceof Number && right instanceof Number) {
			BigDecimal leftNumber = toBigDecimal(left);
			BigDecimal rightNumber = toBigDecimal(right);
			if (leftNumber != null && rightNumber != null) {
				return leftNumber.compareTo(rightNumber) == 0;
			}
		}
		if (left instanceof Collection<?> leftCollection && right instanceof Collection<?> rightCollection) {
			if (leftCollection.size() != rightCollection.size()) {
				return false;
			}
			List<Object> remaining = new ArrayList<>(rightCollection);
			for (Object leftItem : leftCollection) {
				boolean matched = false;
				Iterator<Object> iterator = remaining.iterator();
				while (iterator.hasNext()) {
					if (valueEquals(leftItem, iterator.next())) {
						iterator.remove();
						matched = true;
						break;
					}
				}
				if (!matched) {
					return false;
				}
			}
			return true;
		}
		return left.equals(right);
	}

	private static BigDecimal toBigDecimal(Object value) {
		if (!(value instanceof Number number)) {
			return null;
		}
		if (number instanceof BigDecimal decimal) {
			return decimal;
		}
		if (number instanceof BigInteger integer) {
			return new BigDecimal(integer);
		}
		try {
			return new BigDecimal(number.toString());
		}
		catch (NumberFormatException failure) {
			return null;
		}
	}

	private enum ConditionResult {
		MATCH, NO_MATCH, MISSING, INVALID, EVALUATOR_MISSING, FAILED
	}

}
