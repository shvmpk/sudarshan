package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.Objects;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpHeaders;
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
		if (!response.isCommitted() && !response.containsHeader(HttpHeaders.WWW_AUTHENTICATE)
				&& requiresBearerChallenge(request, errorCode)) {
			response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
		}
		writer.write(request, response, errorCode);
	}

	private static boolean requiresBearerChallenge(HttpServletRequest request, SecurityErrorCode errorCode) {
		if (errorCode == SecurityErrorCode.AUTHENTICATION_REQUIRED
				|| errorCode == SecurityErrorCode.INVALID_TOKEN
				|| errorCode == SecurityErrorCode.TOKEN_EXPIRED) {
			return true;
		}
		String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
		return authorization != null && authorization.trim().regionMatches(true, 0, "Bearer ", 0, 7);
	}

}
