package com.shvmpk.sudarshan.core.error;

/**
 * Safe authorization failure carrying an HTTP 403 error code.
 */
public class AuthorizationException extends SudarshanException {

	private static final long serialVersionUID = 1L;

	public AuthorizationException(SecurityErrorCode errorCode) {
		this(errorCode, null);
	}

	public AuthorizationException(SecurityErrorCode errorCode, Throwable cause) {
		super(requireAuthorizationErrorCode(errorCode), cause);
	}

	private static SecurityErrorCode requireAuthorizationErrorCode(SecurityErrorCode errorCode) {
		if (errorCode == null || errorCode.httpStatus() != 403) {
			throw new IllegalArgumentException("AuthorizationException requires an HTTP 403 error code");
		}
		return errorCode;
	}

}
