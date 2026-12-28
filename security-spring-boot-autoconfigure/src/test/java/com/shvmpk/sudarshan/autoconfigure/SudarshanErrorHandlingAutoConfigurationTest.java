package com.shvmpk.sudarshan.autoconfigure;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.exceptions.SudarshanAccessDeniedHandler;
import com.shvmpk.sudarshan.exceptions.SudarshanAuthenticationEntryPoint;
import com.shvmpk.sudarshan.exceptions.SudarshanExceptionHandler;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;

import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.validation.autoconfigure.ValidationAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class SudarshanErrorHandlingAutoConfigurationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanErrorHandlingAutoConfiguration.class));

	@Test
	void registersBasicErrorContractBeansForServletApplications() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			assertNotNull(context.getBean(ErrorResponseWriter.class));
			assertNotNull(context.getBean(CorrelationIdFilter.class));
			assertNotNull(context.getBean(SudarshanExceptionHandler.class));
			assertNotNull(context.getBean(SudarshanAuthenticationEntryPoint.class));
			assertNotNull(context.getBean(SudarshanAccessDeniedHandler.class));
		});
	}

	@Test
	void correlationFilterRunsBeforeSecurityFilterChain() {
		assertEquals(org.springframework.core.Ordered.HIGHEST_PRECEDENCE,
				org.springframework.core.annotation.OrderUtils.getOrder(CorrelationIdFilter.class));
	}

	@Test
	void nonServletContextRegistersNoErrorContractBeans() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SudarshanErrorHandlingAutoConfiguration.class))
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.containsBean("errorResponseWriter"));
				assertFalse(context.containsBean("correlationIdFilter"));
				assertFalse(context.containsBean("sudarshanExceptionHandler"));
				assertFalse(context.containsBean("sudarshanAuthenticationEntryPoint"));
				assertFalse(context.containsBean("sudarshanAccessDeniedHandler"));
			});
	}

	@Test
	void applicationDefinedBeansReplaceFrameworkDefaults() {
		this.contextRunner.withUserConfiguration(CustomErrorBeans.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.containsBean("customErrorResponseWriter"));
			assertTrue(context.containsBean("customCorrelationIdFilter"));
			assertTrue(context.containsBean("customExceptionHandler"));
			assertTrue(context.containsBean("customAuthenticationEntryPoint"));
			assertTrue(context.containsBean("customAccessDeniedHandler"));
			assertFalse(context.containsBean("errorResponseWriter"));
			assertFalse(context.containsBean("correlationIdFilter"));
			assertFalse(context.containsBean("sudarshanExceptionHandler"));
			assertFalse(context.containsBean("sudarshanAuthenticationEntryPoint"));
			assertFalse(context.containsBean("sudarshanAccessDeniedHandler"));
			assertSame(context.getBean(CustomErrorResponseWriter.class), context.getBean(ErrorResponseWriter.class));
		});
	}

	@Test
	void mvcContractPropagatesCorrelationIdAndValidatesInputSafely() {
		new WebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SudarshanErrorHandlingAutoConfiguration.class,
					WebMvcAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class,
					JacksonAutoConfiguration.class, ValidationAutoConfiguration.class))
			.withUserConfiguration(TestWebConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				CorrelationIdFilter filter = context.getBean(CorrelationIdFilter.class);
				MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).addFilters(filter).build();

				MvcResult validation = mockMvc
					.perform(get("/auto/validate").param("name", " ")
						.header(CorrelationIdContext.HEADER_NAME, "auto-corr-400"))
					.andReturn();
				assertErrorResponse(validation.getResponse(), 400, SecurityErrorCode.VALIDATION_FAILED,
						"/auto/validate", "auto-corr-400", "raw validation detail");
				assertNull(MDC.get(CorrelationId.MDC_KEY));

				MvcResult bodyValidation = mockMvc
					.perform(post("/auto/validate-body").contentType(MediaType.APPLICATION_JSON)
						.content("{\"name\":\"\"}")
						.header(CorrelationIdContext.HEADER_NAME, "auto-corr-body-400"))
					.andReturn();
				assertErrorResponse(bodyValidation.getResponse(), 400, SecurityErrorCode.VALIDATION_FAILED,
						"/auto/validate-body", "auto-corr-body-400", "raw body secret", "name");

				MvcResult forbidden = mockMvc
					.perform(get("/auto/forbidden").header(CorrelationIdContext.HEADER_NAME, "auto-corr-403"))
					.andReturn();
				assertErrorResponse(forbidden.getResponse(), 403, SecurityErrorCode.TENANT_ACCESS_DENIED,
						"/auto/forbidden", "auto-corr-403", "raw tenant detail");

				MvcResult conflict = mockMvc.perform(get("/auto/conflict")).andReturn();
				JsonNode conflictBody = assertErrorResponse(conflict.getResponse(), 409, SecurityErrorCode.CONFLICT,
						"/auto/conflict", null, "raw conflict secret");
				new CorrelationId(conflictBody.get("correlationId").asString());

				MvcResult internal = mockMvc
					.perform(get("/auto/internal").header(CorrelationIdContext.HEADER_NAME, "auto-corr-500"))
					.andReturn();
				assertErrorResponse(internal.getResponse(), 500, SecurityErrorCode.INTERNAL_ERROR, "/auto/internal",
						"auto-corr-500", "raw internal secret", "java.lang.IllegalStateException");
			});
	}

	@Test
	void autoConfiguredSecurityRespondersUseSameSafeContract() throws Exception {
		this.contextRunner.run(context -> {
			ErrorResponseWriter writer = context.getBean(ErrorResponseWriter.class);
			SudarshanAuthenticationEntryPoint entryPoint = new SudarshanAuthenticationEntryPoint(writer);
			SudarshanAccessDeniedHandler accessDeniedHandler = new SudarshanAccessDeniedHandler(writer);
			MockHttpServletRequest entryPointRequest = new MockHttpServletRequest("GET", "/api/private");
			entryPointRequest.addHeader(CorrelationIdContext.HEADER_NAME, "auto-entry-corr");
			MockHttpServletResponse entryPointResponse = new MockHttpServletResponse();
			entryPoint.commence(entryPointRequest, entryPointResponse,
					new org.springframework.security.authentication.InsufficientAuthenticationException("raw"));
			assertErrorResponse(entryPointResponse, 401, SecurityErrorCode.AUTHENTICATION_REQUIRED, "/api/private",
					"auto-entry-corr", "raw");

			MockHttpServletRequest deniedRequest = new MockHttpServletRequest("GET", "/api/admin");
			deniedRequest.addHeader(CorrelationIdContext.HEADER_NAME, "auto-denied-corr");
			MockHttpServletResponse deniedResponse = new MockHttpServletResponse();
			accessDeniedHandler.handle(deniedRequest, deniedResponse,
					new org.springframework.security.access.AccessDeniedException("raw permission secret"));
			assertErrorResponse(deniedResponse, 403, SecurityErrorCode.FORBIDDEN, "/api/admin", "auto-denied-corr",
					"raw permission secret");
		});
	}

	private static JsonNode assertErrorResponse(MockHttpServletResponse response, int expectedStatus,
			SecurityErrorCode expectedCode, String expectedPath, String expectedCorrelationId,
			String... forbiddenFragments) throws Exception {
		assertEquals(expectedStatus, response.getStatus());
		assertNotNull(response.getContentType());
		assertTrue(MediaType.parseMediaType(response.getContentType()).isCompatibleWith(MediaType.APPLICATION_JSON));
		assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL));
		String body = response.getContentAsString(StandardCharsets.UTF_8);
		JsonNode json = JSON_MAPPER.readTree(body);
		assertNotNull(json);
		assertEquals(Set.of("timestamp", "status", "error", "message", "path", "correlationId"),
				new HashSet<>(json.propertyNames()));
		assertEquals(expectedStatus, json.get("status").asInt());
		assertEquals(expectedCode.code(), json.get("error").asString());
		assertEquals(expectedCode.defaultMessage(), json.get("message").asString());
		assertEquals(expectedPath, json.get("path").asString());
		String correlationId = json.get("correlationId").asString();
		new CorrelationId(correlationId);
		assertEquals(correlationId, response.getHeader(CorrelationIdContext.HEADER_NAME));
		if (expectedCorrelationId != null) {
			assertEquals(expectedCorrelationId, correlationId);
		}
		for (String forbidden : forbiddenFragments) {
			assertFalse(body.contains(forbidden),
					() -> "response leaked forbidden fragment '" + forbidden + "': " + body);
		}
		assertFalse(body.contains("stackTrace"));
		return json;
	}

	@Configuration(proxyBeanMethods = false)
	@Import(TestErrorController.class)
	static class TestWebConfiguration {

	}

	@RestController
	@RequestMapping("/auto")
	static class TestErrorController {

		@GetMapping("/validate")
		String validate(@RequestParam @NotBlank String name) {
			return name;
		}

		@PostMapping("/validate-body")
		String validateBody(@Valid @RequestBody TestPayload payload) {
			return payload.name();
		}

		@GetMapping("/forbidden")
		String forbidden() {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED,
					new RuntimeException("raw tenant detail"));
		}

		@GetMapping("/conflict")
		String conflict() {
			throw new SudarshanException(SecurityErrorCode.CONFLICT, new RuntimeException("raw conflict secret"));
		}

		@GetMapping("/internal")
		String internal() {
			throw new IllegalStateException("raw internal secret");
		}

	}

	record TestPayload(@NotBlank String name) {
	}

	@Configuration(proxyBeanMethods = false)
	static class CustomErrorBeans {

		@Bean
		CustomErrorResponseWriter customErrorResponseWriter() {
			return new CustomErrorResponseWriter();
		}

		@Bean
		CorrelationIdFilter customCorrelationIdFilter() {
			return new CorrelationIdFilter();
		}

		@Bean
		SudarshanExceptionHandler customExceptionHandler(ErrorResponseWriter writer) {
			return new SudarshanExceptionHandler(writer);
		}

		@Bean
		SudarshanAuthenticationEntryPoint customAuthenticationEntryPoint(ErrorResponseWriter writer) {
			return new SudarshanAuthenticationEntryPoint(writer);
		}

		@Bean
		SudarshanAccessDeniedHandler customAccessDeniedHandler(ErrorResponseWriter writer) {
			return new SudarshanAccessDeniedHandler(writer);
		}

	}

	static class CustomErrorResponseWriter extends ErrorResponseWriter {

	}

}
