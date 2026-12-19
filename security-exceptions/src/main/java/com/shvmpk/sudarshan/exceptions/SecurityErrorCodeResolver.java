package com.shvmpk.sudarshan.exceptions;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.AuthenticationException;

/**
 * Maps Spring Security and Sudarshan exceptions to safe error codes without
 * ever using exception messages or causes as client-facing output.
 */
final class SecurityErrorCodeResolver {

	private static final int MAX_CAUSE_DEPTH = 16;

	private SecurityErrorCodeResolver() {
	}

	static SecurityErrorCode forAuthenticationFailure(AuthenticationException exception) {
		SecurityErrorCode causeCode = findCauseCode(exception, 401);
		if (causeCode != null) {
			return causeCode;
		}
		if (exception instanceof InsufficientAuthenticationException) {
			return SecurityErrorCode.AUTHENTICATION_REQUIRED;
		}
		return SecurityErrorCode.AUTHENTICATION_FAILED;
	}

	static SecurityErrorCode forAccessDenied(AccessDeniedException exception) {
		SecurityErrorCode causeCode = findCauseCode(exception, 403);
		return causeCode != null ? causeCode : SecurityErrorCode.FORBIDDEN;
	}

	private static SecurityErrorCode findCauseCode(Throwable failure, int expectedStatus) {
		Throwable current = failure;
		for (int depth = 0; current != null && depth < MAX_CAUSE_DEPTH; depth++) {
			if (current instanceof SudarshanException sudarshanException
					&& sudarshanException.errorCode().httpStatus() == expectedStatus) {
				return sudarshanException.errorCode();
			}
			Throwable cause = current.getCause();
			if (cause == current) {
				break;
			}
			current = cause;
		}
		return null;
	}

}
