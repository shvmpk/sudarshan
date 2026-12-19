package com.shvmpk.sudarshan.exceptions;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import jakarta.validation.ConstraintViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.mock.http.MockHttpInputMessage;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.BindException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

class SudarshanExceptionHandlerTest {

	private MockMvc mockMvc;

	@BeforeEach
	void setUp() {
		this.mockMvc = MockMvcBuilders.standaloneSetup(new ErrorController())
			.setControllerAdvice(new SudarshanExceptionHandler(new ErrorResponseWriter()))
			.addFilters(new CorrelationIdFilter())
			.build();
	}

	@Test
	void validationAndInvalidRequestFailuresReturn400SafeContract() throws Exception {
		assertMappedError(get("/validation"), 400, SecurityErrorCode.VALIDATION_FAILED, "/validation",
				"client-corr-400", "raw validation secret");
		assertMappedError(get("/constraint"), 400, SecurityErrorCode.VALIDATION_FAILED, "/constraint", null,
				"raw constraint secret");
		assertMappedError(get("/invalid-request"), 400, SecurityErrorCode.INVALID_REQUEST, "/invalid-request", null,
				"raw parameter secret");
		assertMappedError(get("/invalid-body"), 400, SecurityErrorCode.INVALID_REQUEST, "/invalid-body", null,
				"raw json secret");
	}

	@Test
	void invalidAndExpiredTokenFailuresReturn401SafeContract() throws Exception {
		assertMappedError(get("/invalid-token"), 401, SecurityErrorCode.INVALID_TOKEN, "/invalid-token",
				"client-corr-401", "raw jwt token", "abc.def.ghi");
		assertMappedError(get("/expired-token"), 401, SecurityErrorCode.TOKEN_EXPIRED, "/expired-token", null,
				"raw jwt token", "abc.def.ghi");
		assertMappedError(get("/authentication-failure"), 401, SecurityErrorCode.AUTHENTICATION_FAILED,
				"/authentication-failure", null, "raw auth header", "bearer secret");
		assertMappedError(get("/mfa-failure"), 401, SecurityErrorCode.MFA_FAILED, "/mfa-failure", null,
				"raw mfa secret");
	}

	@Test
	void invalidOAuthRequestReturns400SafeContract() throws Exception {
		assertMappedError(get("/invalid-oauth-request"), 400, SecurityErrorCode.INVALID_OAUTH_REQUEST,
				"/invalid-oauth-request", null, "raw oauth secret");
	}

	@Test
	void authorizationFailuresReturn403SafeContract() throws Exception {
		assertMappedError(get("/forbidden"), 403, SecurityErrorCode.FORBIDDEN, "/forbidden", "client-corr-403",
				"raw permission secret");
		assertMappedError(get("/tenant-denied"), 403, SecurityErrorCode.TENANT_ACCESS_DENIED, "/tenant-denied", null,
				"raw tenant secret");
		assertMappedError(get("/policy-failure"), 403, SecurityErrorCode.POLICY_EVALUATION_FAILED, "/policy-failure",
				null, "raw policy secret");
	}

	@Test
	void notFoundFailuresReturn404SafeContract() throws Exception {
		assertMappedError(get("/not-found"), 404, SecurityErrorCode.NOT_FOUND, "/not-found", "client-corr-404",
				"raw-path-secret", "raw not found secret");
		assertMappedError(get("/not-found-response-status"), 404, SecurityErrorCode.NOT_FOUND,
				"/not-found-response-status", null, "raw reason secret");
	}

	@Test
	void conflictReturns409SafeContractWithoutQueryString() throws Exception {
		MvcResult result = assertMappedError(get("/conflict").queryParam("token", "raw-query-secret"), 409,
				SecurityErrorCode.CONFLICT, "/conflict", "client-corr-409", "raw conflict detail",
				"raw-query-secret");
		assertEquals("/conflict", ErrorContractTestSupport.JSON_MAPPER
			.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8))
			.get("path")
			.asString());
	}

	@Test
	void integrationFailureReturns503SafeContract() throws Exception {
		assertMappedError(get("/integration"), 503, SecurityErrorCode.INTEGRATION_UNAVAILABLE, "/integration",
				"client-corr-503", "raw-integration-secret", "keycloak.internal", "https://");
	}

	@Test
	void internalAndConfigurationFailuresReturn500SafeContract() throws Exception {
		assertMappedError(get("/internal"), 500, SecurityErrorCode.INTERNAL_ERROR, "/internal", "client-corr-500",
				"raw internal secret", "stack trace detail", "password");
		assertMappedError(get("/configuration"), 500, SecurityErrorCode.CONFIGURATION_ERROR, "/configuration", null,
				"raw config secret", "property");
	}

	@Test
	void missingAndMalformedCorrelationIdsAreGeneratedSafely() throws Exception {
		MvcResult missing = this.mockMvc.perform(get("/conflict")).andReturn();
		String missingCorrelationId = ErrorContractTestSupport
			.assertErrorContract(missing.getResponse(), 409, SecurityErrorCode.CONFLICT, "/conflict", null)
			.get("correlationId")
			.asString();
		new CorrelationId(missingCorrelationId);

		String malformed = "bad correlation value!";
		MvcResult replaced = this.mockMvc
			.perform(get("/internal").header(CorrelationIdContext.HEADER_NAME, malformed))
			.andReturn();
		CorrelationId generated = new CorrelationId(ErrorContractTestSupport
			.assertErrorContract(replaced.getResponse(), 500, SecurityErrorCode.INTERNAL_ERROR, "/internal", null,
					malformed, "raw internal secret")
			.get("correlationId")
			.asString());
		assertNotEquals(malformed, generated.value());
	}

	@Test
	void methodNotAllowedReturns405SafeContract() throws Exception {
		assertMappedError(get("/only-post"), 405, SecurityErrorCode.METHOD_NOT_ALLOWED, "/only-post", null,
				"raw method secret");
	}

	private MvcResult assertMappedError(MockHttpServletRequestBuilder builder, int expectedStatus,
			SecurityErrorCode expectedCode, String expectedPath, String incomingCorrelationId,
			String... forbiddenFragments) throws Exception {
		if (incomingCorrelationId != null) {
			builder.header(CorrelationIdContext.HEADER_NAME, incomingCorrelationId);
		}
		MvcResult result = this.mockMvc.perform(builder).andReturn();
		ErrorContractTestSupport.assertErrorContract(result.getResponse(), expectedStatus, expectedCode, expectedPath,
				incomingCorrelationId, forbiddenFragments);
		return result;
	}

	@RestController
	static class ErrorController {

		@GetMapping("/validation")
		String validation() throws BindException {
			BindException exception = new BindException(new Object(), "payload");
			exception.reject("invalid", "raw validation secret");
			throw exception;
		}

		@GetMapping("/constraint")
		String constraint() {
			throw new ConstraintViolationException("raw constraint secret", Set.of());
		}

		@GetMapping("/invalid-request")
		String invalidRequest() throws MissingServletRequestParameterException {
			throw new MissingServletRequestParameterException("requiredId", "String");
		}

		@GetMapping("/invalid-body")
		String invalidBody() {
			throw new HttpMessageNotReadableException("raw json secret",
					new MockHttpInputMessage(new byte[0]));
		}

		@GetMapping("/invalid-token")
		String invalidToken() {
			throw new SudarshanException(SecurityErrorCode.INVALID_TOKEN,
					new RuntimeException("raw jwt token abc.def.ghi"));
		}

		@GetMapping("/expired-token")
		String expiredToken() {
			throw new SudarshanException(SecurityErrorCode.TOKEN_EXPIRED,
					new RuntimeException("raw jwt token abc.def.ghi"));
		}

		@GetMapping("/authentication-failure")
		String authenticationFailure() {
			throw new AuthenticationException("raw auth header bearer secret") {
			};
		}

		@GetMapping("/mfa-failure")
		String mfaFailure() {
			throw new SudarshanException(SecurityErrorCode.MFA_FAILED, new RuntimeException("raw mfa secret"));
		}

		@GetMapping("/invalid-oauth-request")
		String invalidOAuthRequest() {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST,
					new RuntimeException("raw oauth secret"));
		}

		@GetMapping("/forbidden")
		String forbidden() {
			throw new AccessDeniedException("raw permission secret");
		}

		@GetMapping("/tenant-denied")
		String tenantDenied() {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED,
					new RuntimeException("raw tenant secret"));
		}

		@GetMapping("/policy-failure")
		String policyFailure() {
			throw new SudarshanException(SecurityErrorCode.POLICY_EVALUATION_FAILED,
					new RuntimeException("raw policy secret"));
		}

		@GetMapping("/not-found")
		String notFound() throws NoResourceFoundException {
			throw new NoResourceFoundException(HttpMethod.GET, "raw-path-secret", "/missing");
		}

		@GetMapping("/not-found-response-status")
		String notFoundResponseStatus() {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "raw reason secret");
		}

		@GetMapping("/conflict")
		String conflict() {
			throw new SudarshanException(SecurityErrorCode.CONFLICT, new RuntimeException("raw conflict detail"));
		}

		@GetMapping("/integration")
		String integration() {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE,
					new RuntimeException("https://keycloak.internal?secret=raw-integration-secret"));
		}

		@GetMapping("/internal")
		String internal() {
			throw new IllegalStateException("raw internal secret stack trace detail password=secret");
		}

		@GetMapping("/configuration")
		String configuration() {
			throw new SudarshanException(SecurityErrorCode.CONFIGURATION_ERROR,
					new RuntimeException("raw config secret property"));
		}

		@PostMapping("/only-post")
		String onlyPost() {
			return "ok";
		}

	}

}
