package com.shvmpk.sudarshan.authentication.web;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanCsrfProtectionMatcherTest {

	private final SudarshanCsrfProtectionMatcher matcher = new SudarshanCsrfProtectionMatcher();

	@Test
	void ignoresSafeHttpMethodsEvenWithSessionAndCookies() {
		for (String method : new String[] { "GET", "HEAD", "OPTIONS", "TRACE" }) {
			MockHttpServletRequest request = new MockHttpServletRequest(method, "/api/items");
			request.setSession(new MockHttpSession());
			request.setCookies(new Cookie("JSESSIONID", "abc"));
			assertFalse(this.matcher.matches(request), method + " should be CSRF-safe");
		}
	}

	@Test
	void skipsCsrfForSingleValidBearerHeaderWithoutSession() {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/items");
		request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig");
		assertFalse(this.matcher.matches(request));

		MockHttpServletRequest lowerScheme = new MockHttpServletRequest("DELETE", "/api/items/1");
		lowerScheme.addHeader(HttpHeaders.AUTHORIZATION, "bearer token.value.sig");
		lowerScheme.setCookies(new Cookie("JSESSIONID", "stale-cookie"));
		assertFalse(this.matcher.matches(lowerScheme));
	}

	@Test
	void skipsCsrfForSessionlessRequestWithoutAuthCookies() {
		MockHttpServletRequest anonymous = new MockHttpServletRequest("POST", "/api/items");
		assertFalse(this.matcher.matches(anonymous));

		MockHttpServletRequest unrelatedCookie = new MockHttpServletRequest("POST", "/public/webhook");
		unrelatedCookie.setCookies(new Cookie("ui_theme", "dark"));
		assertFalse(this.matcher.matches(unrelatedCookie));
	}

	@Test
	void enforcesCsrfForExistingSessionAmbientCookiesOrMalformedBearerHeaders() {
		MockHttpServletRequest withSession = new MockHttpServletRequest("POST", "/api/items");
		withSession.setSession(new MockHttpSession());
		withSession.addHeader(HttpHeaders.AUTHORIZATION, "Bearer valid.token.sig");
		assertTrue(this.matcher.matches(withSession), "existing HttpSession must always require CSRF");

		for (String cookieName : new String[] { "JSESSIONID", "SESSION", "XSRF-TOKEN", "KEYCLOAK_IDENTITY" }) {
			MockHttpServletRequest withCookie = new MockHttpServletRequest("POST", "/api/items");
			withCookie.setCookies(new Cookie(cookieName, "value"));
			assertTrue(this.matcher.matches(withCookie), cookieName + " must trigger CSRF protection");
		}

		MockHttpServletRequest duplicateAuth = new MockHttpServletRequest("POST", "/api/items");
		duplicateAuth.addHeader(HttpHeaders.AUTHORIZATION, "Bearer one");
		duplicateAuth.addHeader(HttpHeaders.AUTHORIZATION, "Bearer two");
		duplicateAuth.setCookies(new Cookie("JSESSIONID", "session-id"));
		assertTrue(this.matcher.matches(duplicateAuth));

		MockHttpServletRequest whitespaceToken = new MockHttpServletRequest("POST", "/api/items");
		whitespaceToken.addHeader(HttpHeaders.AUTHORIZATION, "Bearer bad token");
		whitespaceToken.setCookies(new Cookie("JSESSIONID", "session-id"));
		assertTrue(this.matcher.matches(whitespaceToken));
	}

}
