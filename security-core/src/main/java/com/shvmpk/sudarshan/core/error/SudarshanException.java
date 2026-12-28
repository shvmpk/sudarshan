package com.shvmpk.sudarshan.core.error;

import java.util.Objects;

/**
 * Base runtime exception for Sudarshan security failures with a safe message.
 *
 * <p>
 * The exception message is always the generic message of its {@link SecurityErrorCode}.
 * Causes may contain internal diagnostic details for server-side logging, but exception
 * handlers must never expose those causes to API consumers.
 * </p>
 */
public class SudarshanException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final SecurityErrorCode errorCode;

	public SudarshanException(SecurityErrorCode errorCode) {
		this(errorCode, null);
	}

	public SudarshanException(SecurityErrorCode errorCode, Throwable cause) {
		super(Objects.requireNonNull(errorCode, "errorCode must not be null").defaultMessage(), cause);
		this.errorCode = errorCode;
	}

	public final SecurityErrorCode errorCode() {
		return errorCode;
	}

	@Override
	public final String getMessage() {
		return errorCode.defaultMessage();
	}

}
