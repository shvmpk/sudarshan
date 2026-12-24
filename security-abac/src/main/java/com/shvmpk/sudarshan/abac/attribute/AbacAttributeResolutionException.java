package com.shvmpk.sudarshan.abac.attribute;

import java.util.Objects;

/**
 * Sanitized failure raised when ABAC attribute resolution must deny.
 */
public final class AbacAttributeResolutionException extends RuntimeException {

	private final String reasonCode;

	/**
	 * Creates a resolution failure with a safe reason code.
	 * @param reasonCode safe non-sensitive reason code
	 */
	public AbacAttributeResolutionException(String reasonCode) {
		this(reasonCode, null);
	}

	/**
	 * Creates a resolution failure with a safe reason code and optional cause.
	 * @param reasonCode safe non-sensitive reason code
	 * @param cause underlying failure; never included in public messages
	 */
	public AbacAttributeResolutionException(String reasonCode, Throwable cause) {
		super(Objects.requireNonNull(reasonCode, "reasonCode must not be null"), cause);
		this.reasonCode = reasonCode;
	}

	public String reasonCode() {
		return this.reasonCode;
	}

}
