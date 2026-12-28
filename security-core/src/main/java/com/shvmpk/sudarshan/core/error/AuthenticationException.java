package com.shvmpk.sudarshan.core.error;

/**
 * Safe authentication failure carrying an HTTP 401 error code.
 */
public class AuthenticationException extends SudarshanException {

	private static final long serialVersionUID = 1L;

	public AuthenticationException(SecurityErrorCode errorCode) {
		this(errorCode, null);
	}

	public AuthenticationException(SecurityErrorCode errorCode, Throwable cause) {
		super(requireAuthenticationErrorCode(errorCode), cause);
	}

	private static SecurityErrorCode requireAuthenticationErrorCode(SecurityErrorCode errorCode) {
		if (errorCode == null || errorCode.httpStatus() != 401) {
			throw new IllegalArgumentException("AuthenticationException requires an HTTP 401 error code");
		}
		return errorCode;
	}

}
