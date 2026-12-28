package com.shvmpk.sudarshan.abac;

/**
 * Extension point for application-specific ABAC conditions.
 *
 * <p>
 * Implementations register under {@link #type()} and are invoked for conditions created
 * with {@link AbacCondition#custom(String, java.util.Map)}. Evaluators must return
 * {@code false} when requirements are not met and must not treat missing attributes or
 * provider failures as satisfied; exceptions fail closed to a safe denial.
 * </p>
 */
public interface AbacConditionEvaluator {

	/**
	 * Returns the condition type handled by this evaluator.
	 * @return non-blank condition type identifier
	 */
	String type();

	/**
	 * Evaluates a custom condition.
	 * @param condition custom ABAC condition
	 * @param context evaluation context with request and resolved attributes
	 * @return true only when the condition is satisfied
	 */
	boolean evaluate(AbacCondition condition, AbacEvaluationContext context);

}
