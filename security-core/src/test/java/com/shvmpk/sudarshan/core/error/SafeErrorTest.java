package com.shvmpk.sudarshan.core.error;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class SafeErrorTest {

	@Test
	void everyErrorCodeHasAValidHttpStatusAndSafeMessage() {
		for (SecurityErrorCode errorCode : SecurityErrorCode.values()) {
			assertTrue(errorCode.httpStatus() >= 400 && errorCode.httpStatus() <= 599,
					errorCode + " must be an HTTP error status");
			assertEquals(errorCode.name(), errorCode.code());
			assertFalse(errorCode.defaultMessage().isBlank());
			for (int index = 0; index < errorCode.defaultMessage().length(); index++) {
				assertFalse(Character.isISOControl(errorCode.defaultMessage().charAt(index)),
						errorCode + " must not contain control characters");
			}
		}
		assertEquals(401, SecurityErrorCode.AUTHENTICATION_REQUIRED.httpStatus());
		assertEquals(401, SecurityErrorCode.INVALID_TOKEN.httpStatus());
		assertEquals(403, SecurityErrorCode.FORBIDDEN.httpStatus());
		assertEquals(403, SecurityErrorCode.TENANT_ACCESS_DENIED.httpStatus());
		assertEquals(405, SecurityErrorCode.METHOD_NOT_ALLOWED.httpStatus());
		assertEquals(406, SecurityErrorCode.NOT_ACCEPTABLE.httpStatus());
		assertEquals(415, SecurityErrorCode.UNSUPPORTED_MEDIA_TYPE.httpStatus());
		assertEquals(429, SecurityErrorCode.TOO_MANY_REQUESTS.httpStatus());
	}

	@Test
	void baseExceptionExposesOnlySafeMessageWhileKeepingCauseForServerLogs() {
		IllegalStateException internalFailure = new IllegalStateException(
				"jdbc connection failed for secret=top-secret and token=abc123");
		SudarshanException exception = new SudarshanException(SecurityErrorCode.INVALID_TOKEN, internalFailure);

		assertEquals(SecurityErrorCode.INVALID_TOKEN, exception.errorCode());
		assertSame(internalFailure, exception.getCause());
		assertEquals(SecurityErrorCode.INVALID_TOKEN.defaultMessage(), exception.getMessage());
		assertEquals(SecurityErrorCode.INVALID_TOKEN.defaultMessage(), exception.getLocalizedMessage());
		assertFalse(exception.getMessage().contains("top-secret"));
		assertFalse(exception.getMessage().contains("abc123"));
		assertFalse(exception.toString().contains("top-secret"));
	}

	@Test
	void authenticationExceptionOnlyAcceptsHttp401Codes() {
		AuthenticationException exception = new AuthenticationException(SecurityErrorCode.INVALID_TOKEN);
		assertEquals(SecurityErrorCode.INVALID_TOKEN, exception.errorCode());
		assertEquals(401, exception.errorCode().httpStatus());

		assertThrows(IllegalArgumentException.class,
				() -> new AuthenticationException(SecurityErrorCode.FORBIDDEN));
		assertThrows(IllegalArgumentException.class, () -> new AuthenticationException(null));
	}

	@Test
	void authorizationExceptionOnlyAcceptsHttp403Codes() {
		IllegalStateException cause = new IllegalStateException("policy engine unavailable");
		AuthorizationException exception = new AuthorizationException(SecurityErrorCode.TENANT_ACCESS_DENIED, cause);
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, exception.errorCode());
		assertSame(cause, exception.getCause());
		assertEquals(403, exception.errorCode().httpStatus());
		assertFalse(exception.getMessage().contains("policy engine"));

		assertThrows(IllegalArgumentException.class,
				() -> new AuthorizationException(SecurityErrorCode.INVALID_TOKEN));
		assertThrows(IllegalArgumentException.class, () -> new AuthorizationException(null));
	}

	@Test
	void rejectsNullErrorCodeForBaseException() {
		assertThrows(NullPointerException.class, () -> new SudarshanException(null));
	}
}
