package com.shvmpk.sudarshan.authentication.web;

import java.util.Enumeration;
import java.util.Locale;
import java.util.Set;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpHeaders;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * CSRF request matcher for stateless bearer-token APIs.
 *
 * <p>Avoids blanket {@code csrf.disable()} by enforcing CSRF whenever a
 * state-changing request carries an existing HTTP session or ambient
 * session/CSRF cookie credentials. Pure bearer-token requests (with a single
 * well-formed {@code Authorization: Bearer} header and no existing session) and
 * sessionless requests with no ambient auth cookies skip CSRF so stateless
 * APIs return {@code 401} on anonymous calls and explicit public webhooks can
 * operate safely.</p>
 */
public final class SudarshanCsrfProtectionMatcher implements RequestMatcher {

	private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

	private static final Set<String> AMBIENT_AUTH_COOKIES = Set.of(
			"JSESSIONID",
			"SESSION",
			"XSRF-TOKEN",
			"KEYCLOAK_IDENTITY",
			"KEYCLOAK_SESSION",
			"__Host-session",
			"__Secure-session");

	private final Set<String> cookieNames;

	public SudarshanCsrfProtectionMatcher() {
		this(AMBIENT_AUTH_COOKIES);
	}

	public SudarshanCsrfProtectionMatcher(Set<String> cookieNames) {
		this.cookieNames = Set.copyOf(cookieNames);
	}

	@Override
	public boolean matches(HttpServletRequest request) {
		String method = request.getMethod();
		if (method == null || SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT))) {
			return false;
		}
		// Any server-side session always demands CSRF protection.
		if (request.getSession(false) != null) {
			return true;
		}
		// A single well-formed Bearer header cannot be forged by ambient cookies or HTML forms.
		if (hasSingleBearerHeader(request)) {
			return false;
		}
		return hasAmbientAuthCookie(request);
	}

	private static boolean hasSingleBearerHeader(HttpServletRequest request) {
		Enumeration<String> headers = request.getHeaders(HttpHeaders.AUTHORIZATION);
		if (headers == null || !headers.hasMoreElements()) {
			return false;
		}
		String header = headers.nextElement();
		if (headers.hasMoreElements() || header == null) {
			return false;
		}
		String trimmed = header.trim();
		if (trimmed.length() <= 7 || !trimmed.regionMatches(true, 0, "Bearer ", 0, 7)) {
			return false;
		}
		String token = trimmed.substring(7).trim();
		if (token.isEmpty()) {
			return false;
		}
		for (int i = 0; i < token.length(); i++) {
			char ch = token.charAt(i);
			if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
				return false;
			}
		}
		return true;
	}

	private boolean hasAmbientAuthCookie(HttpServletRequest request) {
		Cookie[] cookies = request.getCookies();
		if (cookies == null) {
			return false;
		}
		for (Cookie cookie : cookies) {
			if (cookie != null && this.cookieNames.contains(cookie.getName())) {
				return true;
			}
		}
		return false;
	}

}
