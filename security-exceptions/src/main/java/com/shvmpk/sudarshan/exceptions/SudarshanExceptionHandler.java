package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.Objects;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.ConstraintViolationException;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.BindException;
import org.springframework.validation.method.MethodValidationException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.ErrorResponseException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Centralized MVC exception handling emitting the standardized safe error contract for
 * validation, authentication, authorization, not-found, conflict, integration, and
 * internal failures.
 *
 * <p>
 * Raw exception messages, causes, stack traces, credentials, and tokens are never
 * returned to clients. Handle failures server-side logging records only the safe error
 * metadata and exception type for 5xx responses.
 * </p>
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SudarshanExceptionHandler {

	private static final Log logger = LogFactory.getLog(SudarshanExceptionHandler.class);

	private final ErrorResponseWriter writer;

	public SudarshanExceptionHandler(ErrorResponseWriter writer) {
		this.writer = Objects.requireNonNull(writer, "writer must not be null");
	}

	@ExceptionHandler(SudarshanException.class)
	public void handleSudarshanException(SudarshanException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, exception.errorCode(), exception);
	}

	@ExceptionHandler(BindException.class)
	public void handleBindException(BindException exception, HttpServletRequest request, HttpServletResponse response)
			throws IOException {
		respond(request, response, SecurityErrorCode.VALIDATION_FAILED, exception);
	}

	@ExceptionHandler({ HandlerMethodValidationException.class, MethodValidationException.class,
			ConstraintViolationException.class })
	public void handleValidationException(Exception exception, HttpServletRequest request, HttpServletResponse response)
			throws IOException {
		respond(request, response, SecurityErrorCode.VALIDATION_FAILED, exception);
	}

	@ExceptionHandler({ ServletRequestBindingException.class, MissingServletRequestPartException.class,
			TypeMismatchException.class, HttpMessageNotReadableException.class })
	public void handleInvalidRequest(Exception exception, HttpServletRequest request, HttpServletResponse response)
			throws IOException {
		respond(request, response, SecurityErrorCode.INVALID_REQUEST, exception);
	}

	@ExceptionHandler({ NoHandlerFoundException.class, NoResourceFoundException.class })
	public void handleNotFound(Exception exception, HttpServletRequest request, HttpServletResponse response)
			throws IOException {
		respond(request, response, SecurityErrorCode.NOT_FOUND, exception);
	}

	@ExceptionHandler(HttpRequestMethodNotSupportedException.class)
	public void handleMethodNotAllowed(HttpRequestMethodNotSupportedException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, SecurityErrorCode.METHOD_NOT_ALLOWED, exception);
	}

	@ExceptionHandler(HttpMediaTypeNotSupportedException.class)
	public void handleUnsupportedMediaType(HttpMediaTypeNotSupportedException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, SecurityErrorCode.UNSUPPORTED_MEDIA_TYPE, exception);
	}

	@ExceptionHandler(HttpMediaTypeNotAcceptableException.class)
	public void handleNotAcceptable(HttpMediaTypeNotAcceptableException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, SecurityErrorCode.NOT_ACCEPTABLE, exception);
	}

	@ExceptionHandler(AccessDeniedException.class)
	public void handleAccessDenied(AccessDeniedException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, SecurityErrorCodeResolver.forAccessDenied(exception), exception);
	}

	@ExceptionHandler(AuthenticationException.class)
	public void handleAuthentication(AuthenticationException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, SecurityErrorCodeResolver.forAuthenticationFailure(exception), exception);
	}

	@ExceptionHandler(ErrorResponseException.class)
	public void handleErrorResponseException(ErrorResponseException exception, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		respond(request, response, errorCodeForStatus(exception.getStatusCode().value()), exception);
	}

	@ExceptionHandler(Exception.class)
	public void handleInternalError(Exception exception, HttpServletRequest request, HttpServletResponse response)
			throws IOException {
		SecurityErrorCode errorCode = (exception instanceof ErrorResponse errorResponse)
				? errorCodeForStatus(errorResponse.getStatusCode().value()) : SecurityErrorCode.INTERNAL_ERROR;
		respond(request, response, errorCode, exception);
	}

	private void respond(HttpServletRequest request, HttpServletResponse response, SecurityErrorCode errorCode,
			Throwable failure) throws IOException {
		if (errorCode.httpStatus() >= 500) {
			logger.warn("Sudarshan error response status=" + errorCode.httpStatus() + " error=" + errorCode.code()
					+ " correlationId=" + CorrelationIdContext.resolve(request).value() + " exception="
					+ failure.getClass().getName());
		}
		writer.write(request, response, errorCode);
	}

	private static SecurityErrorCode errorCodeForStatus(int status) {
		return switch (status) {
			case 400 -> SecurityErrorCode.INVALID_REQUEST;
			case 401 -> SecurityErrorCode.AUTHENTICATION_FAILED;
			case 403 -> SecurityErrorCode.FORBIDDEN;
			case 404 -> SecurityErrorCode.NOT_FOUND;
			case 405 -> SecurityErrorCode.METHOD_NOT_ALLOWED;
			case 406 -> SecurityErrorCode.NOT_ACCEPTABLE;
			case 409 -> SecurityErrorCode.CONFLICT;
			case 415 -> SecurityErrorCode.UNSUPPORTED_MEDIA_TYPE;
			case 503 -> SecurityErrorCode.INTEGRATION_UNAVAILABLE;
			default -> status >= 500 ? SecurityErrorCode.INTERNAL_ERROR : SecurityErrorCode.INVALID_REQUEST;
		};
	}

}
