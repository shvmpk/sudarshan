package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.Objects;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Spring Security authentication entry point that emits the standardized safe
 * error response for unauthenticated and invalidly authenticated requests.
 */
public class SudarshanAuthenticationEntryPoint implements AuthenticationEntryPoint {

	private final ErrorResponseWriter writer;

	public SudarshanAuthenticationEntryPoint(ErrorResponseWriter writer) {
		this.writer = Objects.requireNonNull(writer, "writer must not be null");
	}

	@Override
	public void commence(HttpServletRequest request, HttpServletResponse response,
			AuthenticationException authException) throws IOException, ServletException {
		SecurityErrorCode errorCode = SecurityErrorCodeResolver.forAuthenticationFailure(authException);
		writer.write(request, response, errorCode);
	}

}
