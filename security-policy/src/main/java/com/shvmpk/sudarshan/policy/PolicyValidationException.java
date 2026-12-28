package com.shvmpk.sudarshan.policy;

import java.util.Objects;

/**
 * Safe failure raised when a submitted policy definition fails validation.
 *
 * <p>
 * Messages are sanitized generic descriptions; rejected policy values are never echoed so
 * policy contents cannot leak through error handling.
 * </p>
 */
public final class PolicyValidationException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final String reasonCode;

	/**
	 * Creates a validation failure.
	 * @param reasonCode safe reason code
	 * @param message sanitized validation message
	 */
	public PolicyValidationException(String reasonCode, String message) {
		this(reasonCode, message, null);
	}

	/**
	 * Creates a validation failure with an optional internal cause.
	 * @param reasonCode safe reason code
	 * @param message sanitized validation message
	 * @param cause internal cause, never included in public messages
	 */
	public PolicyValidationException(String reasonCode, String message, Throwable cause) {
		super(requireSafeText(message, "message"), cause);
		this.reasonCode = requireSafeText(reasonCode, "reasonCode");
	}

	public String reasonCode() {
		return this.reasonCode;
	}

	private static String requireSafeText(String value, String field) {
		Objects.requireNonNull(value, field + " must not be null");
		if (value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
		for (int index = 0; index < value.length(); index++) {
			if (Character.isISOControl(value.charAt(index))) {
				throw new IllegalArgumentException(field + " must not contain control characters");
			}
		}
		return value;
	}

}
