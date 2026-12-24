package com.shvmpk.sudarshan.policy;

import java.util.Objects;

/**
 * Safe failure raised by policy lifecycle operations.
 */
public final class PolicyLifecycleException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final String reasonCode;

	/**
	 * Creates a lifecycle failure.
	 * @param reasonCode safe reason code
	 * @param message sanitized lifecycle message
	 */
	public PolicyLifecycleException(String reasonCode, String message) {
		this(reasonCode, message, null);
	}

	/**
	 * Creates a lifecycle failure with an optional internal cause.
	 * @param reasonCode safe reason code
	 * @param message sanitized lifecycle message
	 * @param cause internal cause, never included in public messages
	 */
	public PolicyLifecycleException(String reasonCode, String message, Throwable cause) {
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
