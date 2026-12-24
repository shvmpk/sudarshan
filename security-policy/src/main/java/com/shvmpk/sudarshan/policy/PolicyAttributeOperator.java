package com.shvmpk.sudarshan.policy;

/**
 * Built-in comparison operators supported by policy attribute conditions.
 */
public enum PolicyAttributeOperator {

	/** Attribute value equals the expected value. */
	EQUALS,

	/** Attribute value does not equal the expected value. */
	NOT_EQUALS,

	/** Attribute value is a member of the expected collection. */
	IN,

	/** Attribute value is not a member of the expected collection. */
	NOT_IN,

	/** Text or collection attribute contains the expected value. */
	CONTAINS,

	/** Text attribute starts with the expected text. */
	STARTS_WITH,

	/** Text attribute ends with the expected text. */
	ENDS_WITH,

	/** Numeric attribute is greater than the expected value. */
	GREATER_THAN,

	/** Numeric attribute is greater than or equal to the expected value. */
	GREATER_THAN_OR_EQUAL,

	/** Numeric attribute is less than the expected value. */
	LESS_THAN,

	/** Numeric attribute is less than or equal to the expected value. */
	LESS_THAN_OR_EQUAL,

	/** Instant attribute is before the expected instant. */
	BEFORE,

	/** Instant attribute is after the expected instant. */
	AFTER,

	/** Attribute lies inclusively between two bounds of the same type. */
	BETWEEN,

	/** Attribute resolved to a non-null value. */
	EXISTS;

	/**
	 * Returns the required operand count for this operator.
	 * @return operand count
	 */
	public int operandCount() {
		return switch (this) {
			case EXISTS -> 0;
			case BETWEEN -> 2;
			default -> 1;
		};
	}

}
