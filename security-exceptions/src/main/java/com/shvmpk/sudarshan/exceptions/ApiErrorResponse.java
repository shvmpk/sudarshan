package com.shvmpk.sudarshan.exceptions;

import java.time.Instant;

/**
 * Standardized, client-safe error response body.
 *
 * <p>
 * The body contains only stable error metadata: the UTC timestamp, HTTP status, safe
 * error code, generic message, request path, and correlation ID. Stack traces, exception
 * class names, causes, credentials, tokens, and internal implementation details are never
 * included.
 * </p>
 *
 * @param timestamp UTC instant at which the error response was created
 * @param status HTTP status code
 * @param error stable {@code SecurityErrorCode} name
 * @param message generic client-safe message
 * @param path request path (without query parameters)
 * @param correlationId correlation identifier for the request
 */
public record ApiErrorResponse(Instant timestamp, int status, String error, String message, String path,
		String correlationId) {

	public ApiErrorResponse {
		if (timestamp == null) {
			throw new IllegalArgumentException("timestamp must not be null");
		}
		if (status < 400 || status > 599) {
			throw new IllegalArgumentException("status must be within the HTTP error range");
		}
		requireText(error, "error");
		requireText(message, "message");
		if (path == null) {
			throw new IllegalArgumentException("path must not be null");
		}
		requireText(correlationId, "correlationId");
	}

	private static void requireText(String value, String field) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
	}

}
