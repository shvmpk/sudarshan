package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.Objects;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

/**
 * Spring Security access-denied handler that emits the standardized safe error
 * response for authenticated but unauthorized requests.
 */
public class SudarshanAccessDeniedHandler implements AccessDeniedHandler {

	private final ErrorResponseWriter writer;

	public SudarshanAccessDeniedHandler(ErrorResponseWriter writer) {
		this.writer = Objects.requireNonNull(writer, "writer must not be null");
	}

	@Override
	public void handle(HttpServletRequest request, HttpServletResponse response,
			AccessDeniedException accessDeniedException) throws IOException, ServletException {
		SecurityErrorCode errorCode = SecurityErrorCodeResolver.forAccessDenied(accessDeniedException);
		writer.write(request, response, errorCode);
	}

}
