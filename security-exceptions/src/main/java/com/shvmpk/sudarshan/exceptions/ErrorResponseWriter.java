package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Objects;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import tools.jackson.databind.json.JsonMapper;

/**
 * Writes standardized, client-safe error responses for both MVC exception handling and
 * Spring Security entry points/handlers.
 *
 * <p>
 * Uses a dedicated JSON mapper so application-wide Jackson customizations cannot alter
 * field names or the shape of the error contract. Only safe error codes and generic
 * messages are written; exception causes and internal details are never included.
 * </p>
 */
public class ErrorResponseWriter {

	private static final String CACHE_CONTROL_NO_STORE = "no-store";

	private final JsonMapper jsonMapper;

	/**
	 * Creates a writer using a dedicated default JSON mapper.
	 */
	public ErrorResponseWriter() {
		this(JsonMapper.builder().build());
	}

	/**
	 * Creates a writer with the supplied mapper, primarily for custom serialization
	 * requirements.
	 * @param jsonMapper JSON mapper used to serialize the safe error body
	 */
	public ErrorResponseWriter(JsonMapper jsonMapper) {
		this.jsonMapper = Objects.requireNonNull(jsonMapper, "jsonMapper must not be null");
	}

	/**
	 * Builds the safe error body for a request without writing to the response.
	 * @param request current HTTP request
	 * @param errorCode safe security error code
	 * @return immutable error response body
	 */
	public ApiErrorResponse createResponse(HttpServletRequest request, SecurityErrorCode errorCode) {
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(errorCode, "errorCode must not be null");
		CorrelationId correlationId = CorrelationIdContext.resolve(request);
		String path = request.getRequestURI();
		return new ApiErrorResponse(Instant.now(), errorCode.httpStatus(), errorCode.code(), errorCode.defaultMessage(),
				path != null ? path : "", correlationId.value());
	}

	/**
	 * Writes the standardized error response, including status, JSON content type,
	 * no-store cache header, correlation header, and safe JSON body.
	 * @param request current HTTP request
	 * @param response current HTTP response
	 * @param errorCode safe security error code
	 * @throws IOException if the response cannot be written
	 */
	public void write(HttpServletRequest request, HttpServletResponse response, SecurityErrorCode errorCode)
			throws IOException {
		Objects.requireNonNull(response, "response must not be null");
		ApiErrorResponse body = createResponse(request, errorCode);
		if (response.isCommitted()) {
			return;
		}
		response.setStatus(errorCode.httpStatus());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.setHeader(CorrelationIdContext.HEADER_NAME, body.correlationId());
		response.setHeader(HttpHeaders.CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
		byte[] content = jsonMapper.writeValueAsBytes(body);
		response.setContentLength(content.length);
		response.getOutputStream().write(content);
	}

}
