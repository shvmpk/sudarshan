package com.shvmpk.sudarshan.exceptions;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.AuthenticationException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import org.springframework.http.HttpHeaders;

class SecurityErrorRespondersTest {

	private final ErrorResponseWriter writer = new ErrorResponseWriter();

	private final SudarshanAuthenticationEntryPoint entryPoint = new SudarshanAuthenticationEntryPoint(this.writer);

	private final SudarshanAccessDeniedHandler accessDeniedHandler = new SudarshanAccessDeniedHandler(this.writer);

	@Test
	void authenticationEntryPointMapsInsufficientAuthenticationToSafe401() throws Exception {
		MockHttpServletRequest request = request("/api/private", "client-corr-401");
		MockHttpServletResponse response = new MockHttpServletResponse();

		this.entryPoint.commence(request, response,
				new InsufficientAuthenticationException("raw anonymous token detail"));

		ErrorContractTestSupport.assertErrorContract(response, 401, SecurityErrorCode.AUTHENTICATION_REQUIRED,
				"/api/private", "client-corr-401", "raw anonymous token detail");
		assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE));
	}

	@Test
	void authenticationEntryPointPreservesSafeSudarshanCauseCodes() throws Exception {
		MockHttpServletRequest invalidRequest = request("/api/private", "client-corr-invalid");
		MockHttpServletResponse invalidResponse = new MockHttpServletResponse();
		AuthenticationException invalidToken = new AuthenticationServiceException("raw bearer token",
				new SudarshanException(SecurityErrorCode.INVALID_TOKEN, new RuntimeException("raw jwt payload")));

		this.entryPoint.commence(invalidRequest, invalidResponse, invalidToken);

		ErrorContractTestSupport.assertErrorContract(invalidResponse, 401, SecurityErrorCode.INVALID_TOKEN,
				"/api/private", "client-corr-invalid", "raw bearer token", "raw jwt payload");
		assertEquals("Bearer", invalidResponse.getHeader(HttpHeaders.WWW_AUTHENTICATE));

		MockHttpServletRequest expiredRequest = request("/api/private", null);
		MockHttpServletResponse expiredResponse = new MockHttpServletResponse();
		AuthenticationException expiredToken = new AuthenticationServiceException("raw expired token",
				new SudarshanException(SecurityErrorCode.TOKEN_EXPIRED));

		this.entryPoint.commence(expiredRequest, expiredResponse, expiredToken);

		CorrelationId generated = new CorrelationId(ErrorContractTestSupport
			.assertErrorContract(expiredResponse, 401, SecurityErrorCode.TOKEN_EXPIRED, "/api/private", null,
					"raw expired token")
			.get("correlationId")
			.asString());
		assertNotEquals("raw expired token", generated.value());
	}

	@Test
	void authenticationEntryPointUsesGenericSafeFailureForOtherAuthenticationExceptions() throws Exception {
		MockHttpServletRequest request = request("/api/private", "client-corr-generic");
		MockHttpServletResponse response = new MockHttpServletResponse();

		this.entryPoint.commence(request, response, new BadCredentialsException("raw password value"));

		ErrorContractTestSupport.assertErrorContract(response, 401, SecurityErrorCode.AUTHENTICATION_FAILED,
				"/api/private", "client-corr-generic", "raw password value");
		assertNull(response.getHeader(HttpHeaders.WWW_AUTHENTICATE));
	}

	@Test
	void accessDeniedHandlerReturnsSafe403Contract() throws Exception {
		MockHttpServletRequest request = request("/api/admin", "client-corr-403");
		MockHttpServletResponse response = new MockHttpServletResponse();

		this.accessDeniedHandler.handle(request, response,
				new AccessDeniedException("raw permission evaluation detail"));

		ErrorContractTestSupport.assertErrorContract(response, 403, SecurityErrorCode.FORBIDDEN, "/api/admin",
				"client-corr-403", "raw permission evaluation detail");
	}

	@Test
	void accessDeniedHandlerPreservesSafeSudarshanCauseCodes() throws Exception {
		MockHttpServletRequest tenantRequest = request("/api/tenant", "client-corr-tenant");
		MockHttpServletResponse tenantResponse = new MockHttpServletResponse();

		this.accessDeniedHandler.handle(tenantRequest, tenantResponse,
				new AccessDeniedException("raw tenant secret", new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED)));

		ErrorContractTestSupport.assertErrorContract(tenantResponse, 403, SecurityErrorCode.TENANT_ACCESS_DENIED,
				"/api/tenant", "client-corr-tenant", "raw tenant secret");

		MockHttpServletRequest policyRequest = request("/api/policy", "client-corr-policy");
		MockHttpServletResponse policyResponse = new MockHttpServletResponse();

		this.accessDeniedHandler.handle(policyRequest, policyResponse,
				new AccessDeniedException("raw policy detail",
						new SudarshanException(SecurityErrorCode.POLICY_EVALUATION_FAILED)));

		ErrorContractTestSupport.assertErrorContract(policyResponse, 403, SecurityErrorCode.POLICY_EVALUATION_FAILED,
				"/api/policy", "client-corr-policy", "raw policy detail");
	}

	@Test
	void malformedCorrelationHeaderIsNotReflectedBySecurityResponders() throws Exception {
		MockHttpServletRequest request = request("/api/private", "unsafe correlation value!");
		MockHttpServletResponse response = new MockHttpServletResponse();

		this.entryPoint.commence(request, response,
				new InsufficientAuthenticationException("raw detail"));

		CorrelationId generated = new CorrelationId(ErrorContractTestSupport
			.assertErrorContract(response, 401, SecurityErrorCode.AUTHENTICATION_REQUIRED, "/api/private", null,
					"unsafe correlation value!", "raw detail")
			.get("correlationId")
			.asString());
		assertNotEquals("unsafe correlation value!", generated.value());
	}

	@Test
	void committedResponseIsNotOverwritten() throws Exception {
		MockHttpServletRequest request = request("/api/private", "client-corr-committed");
		MockHttpServletResponse response = new MockHttpServletResponse();
		response.setCommitted(true);

		this.entryPoint.commence(request, response,
				new InsufficientAuthenticationException("raw detail"));

		assertEquals(200, response.getStatus());
		assertEquals(0, response.getContentAsByteArray().length);
	}

	private static MockHttpServletRequest request(String path, String correlationId) {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
		if (correlationId != null) {
			request.addHeader(CorrelationIdContext.HEADER_NAME, correlationId);
		}
		return request;
	}

}
