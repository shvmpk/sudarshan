package com.shvmpk.sudarshan.exceptions;

import java.util.Objects;

import com.shvmpk.sudarshan.core.context.CorrelationId;

import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.MDC;

/**
 * Request-scoped correlation ID propagation and cleanup.
 *
 * <p>
 * Correlation IDs are carried in the {@value #HEADER_NAME} request and response header,
 * stored as a request attribute, and mirrored into SLF4J MDC under
 * {@link CorrelationId#MDC_KEY}. Incoming values are accepted only when they are valid
 * {@link CorrelationId} tokens; missing or malformed values are replaced with a freshly
 * generated identifier and never reflected back.
 * </p>
 */
public final class CorrelationIdContext {

	/** HTTP header carrying the correlation identifier in either direction. */
	public static final String HEADER_NAME = "X-Correlation-ID";

	/** Request attribute holding the resolved {@link CorrelationId}. */
	public static final String REQUEST_ATTRIBUTE = CorrelationIdContext.class.getName() + ".correlationId";

	private CorrelationIdContext() {
	}

	/**
	 * Resolves the correlation ID for the current request from the request attribute,
	 * MDC, or a valid incoming header, generating a new identifier only when none is
	 * available.
	 * @param request current HTTP request
	 * @return the resolved correlation identifier
	 */
	public static CorrelationId resolve(HttpServletRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object attribute = request.getAttribute(REQUEST_ATTRIBUTE);
		if (attribute instanceof CorrelationId correlationId) {
			return correlationId;
		}
		CorrelationId fromMdc = parseOrNull(MDC.get(CorrelationId.MDC_KEY));
		if (fromMdc != null) {
			return fromMdc;
		}
		CorrelationId fromHeader = parseOrNull(request.getHeader(HEADER_NAME));
		if (fromHeader != null) {
			return fromHeader;
		}
		return CorrelationId.generate();
	}

	/**
	 * Resolves an incoming correlation ID header value or generates a new identifier when
	 * the value is missing or invalid.
	 * @param headerValue raw incoming header value
	 * @return a valid correlation identifier
	 */
	static CorrelationId incomingOrDefault(String headerValue) {
		CorrelationId parsed = parseOrNull(headerValue);
		return parsed != null ? parsed : CorrelationId.generate();
	}

	static CorrelationId parseOrNull(String value) {
		if (value == null) {
			return null;
		}
		String candidate = value.trim();
		if (candidate.isEmpty()) {
			return null;
		}
		try {
			return new CorrelationId(candidate);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	/**
	 * Binds a correlation identifier to the request attribute and MDC.
	 * @param request current HTTP request
	 * @param correlationId correlation identifier to bind
	 */
	public static void bind(HttpServletRequest request, CorrelationId correlationId) {
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(correlationId, "correlationId must not be null");
		request.setAttribute(REQUEST_ATTRIBUTE, correlationId);
		MDC.put(CorrelationId.MDC_KEY, correlationId.value());
	}

	/**
	 * Removes the request correlation attribute and MDC entry.
	 * @param request current HTTP request
	 */
	public static void clear(HttpServletRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		request.removeAttribute(REQUEST_ATTRIBUTE);
		MDC.remove(CorrelationId.MDC_KEY);
	}

}
