package com.shvmpk.sudarshan.core.error;

/**
 * Stable error codes with safe, client-facing messages and HTTP statuses.
 *
 * <p>Messages are intentionally generic and must never contain stack traces,
 * tokens, credentials, internal implementation details, or sensitive identity
 * data. Internal details belong in server-side logs with causes attached to
 * the corresponding exception.</p>
 */
public enum SecurityErrorCode {

	INVALID_REQUEST(400, "Invalid request."),
	VALIDATION_FAILED(400, "Request validation failed."),
	INVALID_OAUTH_REQUEST(400, "Invalid OAuth request."),
	TENANT_RESOLUTION_FAILED(400, "Unable to resolve tenant."),
	AUTHENTICATION_REQUIRED(401, "Authentication required."),
	AUTHENTICATION_FAILED(401, "Authentication failed."),
	INVALID_TOKEN(401, "Invalid authentication token."),
	TOKEN_EXPIRED(401, "Authentication token has expired."),
	MFA_REQUIRED(401, "Multi-factor authentication required."),
	MFA_FAILED(401, "Multi-factor authentication failed."),
	FORBIDDEN(403, "Insufficient permissions."),
	TENANT_ACCESS_DENIED(403, "Access denied."),
	POLICY_EVALUATION_FAILED(403, "Access denied."),
	NOT_FOUND(404, "Resource not found."),
	METHOD_NOT_ALLOWED(405, "Method not allowed."),
	NOT_ACCEPTABLE(406, "Requested representation is not acceptable."),
	CONFLICT(409, "Request conflict."),
	UNSUPPORTED_MEDIA_TYPE(415, "Unsupported media type."),
	TOO_MANY_REQUESTS(429, "Too many requests."),
	CONFIGURATION_ERROR(500, "Internal server error."),
	INTERNAL_ERROR(500, "Internal server error."),
	AUDIT_FAILURE(503, "Security audit service unavailable."),
	INTEGRATION_UNAVAILABLE(503, "Security service temporarily unavailable.");

	private final int httpStatus;
	private final String defaultMessage;

	SecurityErrorCode(int httpStatus, String defaultMessage) {
		if (httpStatus < 400 || httpStatus > 599) {
			throw new IllegalArgumentException("httpStatus must be within the HTTP error range");
		}
		if (defaultMessage == null || defaultMessage.isBlank()) {
			throw new IllegalArgumentException("defaultMessage must not be blank");
		}
		for (int index = 0; index < defaultMessage.length(); index++) {
			if (Character.isISOControl(defaultMessage.charAt(index))) {
				throw new IllegalArgumentException("defaultMessage must not contain control characters");
			}
		}
		this.httpStatus = httpStatus;
		this.defaultMessage = defaultMessage;
	}

	public String code() {
		return name();
	}

	public int httpStatus() {
		return httpStatus;
	}

	public String defaultMessage() {
		return defaultMessage;
	}
}
