package com.shvmpk.sudarshan.autoconfigure;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.web.AuthorizeHttpRequestsCustomizer;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationConverter;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.ratelimit.RateLimitDecision;
import com.shvmpk.sudarshan.core.ratelimit.RateLimiter;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.Paths;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.media.StringSchema;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class SudarshanSecurityFilterChainAutoConfigurationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private static final String VALID_TOKEN = "valid-test-token";

	private static final String BAD_TOKEN = "bad-secret-token";

	private static final String DEFAULT_ISSUER = "https://keycloak.example.test/realms/demo";

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(
				SudarshanAutoConfiguration.class,
				SudarshanErrorHandlingAutoConfiguration.class,
				SudarshanJwtAutoConfiguration.class,
				SudarshanSecurityFilterChainAutoConfiguration.class,
				SudarshanOpenApiAutoConfiguration.class,
				SecurityAutoConfiguration.class,
				ServletWebSecurityAutoConfiguration.class,
				SecurityFilterAutoConfiguration.class,
				WebMvcAutoConfiguration.class,
				HttpMessageConvertersAutoConfiguration.class,
				JacksonAutoConfiguration.class))
		.withUserConfiguration(TestJwtDecoderConfiguration.class, TestEndpointsController.class)
		.withPropertyValues(basicKeycloakProperties());

	@Test
	void enforcesDenyByDefaultPublicPathsValidJwtAndBadTokenErrors() {
		this.contextRunner
			.withPropertyValues("enterprise.security.api.public-paths[0]=/public/ping",
					"enterprise.security.api.public-paths[1]=/public/webhook")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = mockMvc(context);

				MvcResult anonymousGet = mvc.perform(get("/api/private")
					.header(CorrelationIdContext.HEADER_NAME, "sec-anon-get")).andReturn();
				assertErrorResponse(anonymousGet.getResponse(), 401, SecurityErrorCode.AUTHENTICATION_REQUIRED,
						"/api/private", "sec-anon-get");
				assertEquals("Bearer", anonymousGet.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE));

				MvcResult anonymousPost = mvc.perform(post("/api/private")
					.header(CorrelationIdContext.HEADER_NAME, "sec-anon-post")).andReturn();
				assertErrorResponse(anonymousPost.getResponse(), 401, SecurityErrorCode.AUTHENTICATION_REQUIRED,
						"/api/private", "sec-anon-post");

				MvcResult publicGet = mvc.perform(get("/public/ping")).andReturn();
				assertEquals(200, publicGet.getResponse().getStatus());
				assertEquals("pong", publicGet.getResponse().getContentAsString());

				MvcResult publicPost = mvc.perform(post("/public/webhook")).andReturn();
				assertEquals(200, publicPost.getResponse().getStatus());
				assertEquals("hook-ok", publicPost.getResponse().getContentAsString());

				MvcResult validGet = mvc.perform(get("/api/private")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
				assertEquals(200, validGet.getResponse().getStatus());
				assertEquals("alice|demo-api|reader", validGet.getResponse().getContentAsString());

				MvcResult badToken = mvc.perform(get("/api/private")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + BAD_TOKEN)
					.header(CorrelationIdContext.HEADER_NAME, "sec-bad-jwt")).andReturn();
				assertErrorResponse(badToken.getResponse(), 401, SecurityErrorCode.AUTHENTICATION_FAILED,
						"/api/private", "sec-bad-jwt", BAD_TOKEN, "jwt-decode-secret");
				assertEquals("Bearer", badToken.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE));
			});
	}

	@Test
	void appliesSecureHeadersAndForbiddenHandlerContract() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			MvcResult secured = mvc.perform(get("/api/private")
				.secure(true)
				.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
			MockHttpServletResponse response = secured.getResponse();
			assertEquals(200, response.getStatus());
			assertEquals("nosniff", response.getHeader("X-Content-Type-Options"));
			assertEquals("DENY", response.getHeader("X-Frame-Options"));
			assertEquals("max-age=31536000 ; includeSubDomains", response.getHeader("Strict-Transport-Security"));
			assertEquals("no-referrer", response.getHeader("Referrer-Policy"));
			assertEquals("no-cache, no-store, max-age=0, must-revalidate", response.getHeader(HttpHeaders.CACHE_CONTROL));
			assertEquals("default-src 'none'; frame-ancestors 'none'", response.getHeader("Content-Security-Policy"));
			assertEquals("camera=(), microphone=(), geolocation=(), payment=()", response.getHeader("Permissions-Policy"));
			assertEquals("0", response.getHeader("X-XSS-Protection"));
			assertEquals("same-origin", response.getHeader("Cross-Origin-Opener-Policy"));
			assertEquals("same-origin", response.getHeader("Cross-Origin-Resource-Policy"));

			MvcResult denied = mvc.perform(get("/api/denied")
				.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)
				.header(CorrelationIdContext.HEADER_NAME, "sec-forbidden")).andReturn();
			assertErrorResponse(denied.getResponse(), 403, SecurityErrorCode.FORBIDDEN, "/api/denied",
					"sec-forbidden", "internal-denied-detail");
		});
	}

	@Test
	void enforcesDenyByDefaultCorsAndExplicitOriginPreflight() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			MvcResult deniedPreflight = mvc.perform(options("/api/private")
				.header(HttpHeaders.ORIGIN, "https://evil.example.test")
				.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET")).andReturn();
			assertEquals(403, deniedPreflight.getResponse().getStatus());
			assertNull(deniedPreflight.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
		});

		this.contextRunner
			.withPropertyValues(
					"enterprise.security.cors.allowed-origins[0]=https://app.example.test",
					"enterprise.security.cors.allow-credentials=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = mockMvc(context);

				MvcResult allowedPreflight = mvc.perform(options("/api/private")
					.header(HttpHeaders.ORIGIN, "https://app.example.test")
					.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
					.header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization,Content-Type")).andReturn();
				assertEquals(200, allowedPreflight.getResponse().getStatus());
				assertEquals("https://app.example.test",
						allowedPreflight.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
				assertEquals("true",
						allowedPreflight.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS));

				MvcResult disallowedPreflight = mvc.perform(options("/api/private")
					.header(HttpHeaders.ORIGIN, "https://evil.example.test")
					.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")).andReturn();
				assertEquals(403, disallowedPreflight.getResponse().getStatus());
				assertNull(disallowedPreflight.getResponse().getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
			});
	}

	@Test
	void enforcesCsrfAppropriatelyInStatelessBearerAndCookieSessionModes() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			MvcResult bearerPost = mvc.perform(post("/api/private")
				.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
			assertEquals(200, bearerPost.getResponse().getStatus());
			assertNull(bearerPost.getResponse().getCookie("XSRF-TOKEN"),
					"stateless bearer requests must not emit CSRF cookies");

			MvcResult ambientCookiePost = mvc.perform(post("/api/private")
				.cookie(new Cookie("JSESSIONID", "ambient-session"))
				.header(CorrelationIdContext.HEADER_NAME, "sec-csrf-cookie")).andReturn();
			assertErrorResponse(ambientCookiePost.getResponse(), 403, SecurityErrorCode.FORBIDDEN,
					"/api/private", "sec-csrf-cookie");

			MvcResult sessionPost = mvc.perform(post("/api/private")
				.session(new MockHttpSession())
				.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)
				.header(CorrelationIdContext.HEADER_NAME, "sec-csrf-session")).andReturn();
			assertErrorResponse(sessionPost.getResponse(), 403, SecurityErrorCode.FORBIDDEN,
					"/api/private", "sec-csrf-session");
		});

		this.contextRunner
			.withPropertyValues(
					"enterprise.security.api.csrf-mode=cookie-session",
					"enterprise.security.api.public-paths[0]=/public/webhook")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = mockMvc(context);

				MvcResult bearerWithoutCsrf = mvc.perform(post("/api/private")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
				assertErrorResponse(bearerWithoutCsrf.getResponse(), 403, SecurityErrorCode.FORBIDDEN,
						"/api/private", null);

				MvcResult publicWithoutCsrf = mvc.perform(post("/public/webhook")).andReturn();
				assertErrorResponse(publicWithoutCsrf.getResponse(), 403, SecurityErrorCode.FORBIDDEN,
						"/public/webhook", null);

				MvcResult withMatchingCsrf = mvc.perform(post("/api/private")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)
					.cookie(new Cookie("XSRF-TOKEN", "csrf-token-value"))
					.header("X-XSRF-TOKEN", "csrf-token-value")).andReturn();
				assertEquals(200, withMatchingCsrf.getResponse().getStatus());
				assertEquals("updated", withMatchingCsrf.getResponse().getContentAsString());
			});
	}

	@Test
	void deniesOpenApiByDefaultAndSanitizesSchemasWhenExplicitlyEnabled() {
		this.contextRunner
			.withPropertyValues("enterprise.security.api.public-paths[0]=/v3/api-docs")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.containsBean("sudarshanOpenApiSanitizer"));
				MockMvc mvc = mockMvc(context);

				MvcResult anonDocs = mvc.perform(get("/v3/api-docs")).andReturn();
				assertEquals(401, anonDocs.getResponse().getStatus());

				MvcResult authDocs = mvc.perform(get("/v3/api-docs")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
				assertErrorResponse(authDocs.getResponse(), 403, SecurityErrorCode.FORBIDDEN, "/v3/api-docs", null);

				MvcResult authSwagger = mvc.perform(get("/swagger-ui/index.html")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
				assertErrorResponse(authSwagger.getResponse(), 403, SecurityErrorCode.FORBIDDEN,
						"/swagger-ui/index.html", null);
			});

		this.contextRunner
			.withPropertyValues("enterprise.security.openapi.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = mockMvc(context);

				MvcResult anonDocs = mvc.perform(get("/v3/api-docs")).andReturn();
				assertEquals(401, anonDocs.getResponse().getStatus());

				MvcResult authDocs = mvc.perform(get("/v3/api-docs")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)).andReturn();
				assertEquals(200, authDocs.getResponse().getStatus());
				assertEquals("docs-ok", authDocs.getResponse().getContentAsString());

				OpenApiCustomizer sanitizer = context.getBean("sudarshanOpenApiSanitizer", OpenApiCustomizer.class);
				OpenAPI openApi = sampleOpenApi();
				sanitizer.customise(openApi);
				assertTrue(openApi.getPaths().containsKey("/api/orders"));
				assertFalse(openApi.getPaths().containsKey("/internal/health"));
				assertFalse(openApi.getPaths().containsKey("/error"));
				assertFalse(openApi.getPaths().containsKey("/actuator/env"));
				assertFalse(openApi.getComponents().getSchemas().containsKey("InternalAdminPayload"));
				assertFalse(openApi.getComponents().getSchemas().containsKey("ClientSecret"));
				@SuppressWarnings("rawtypes")
				Schema userSchema = openApi.getComponents().getSchemas().get("UserResponse");
				assertTrue(userSchema.getProperties().containsKey("displayName"));
				assertFalse(userSchema.getProperties().containsKey("password"));
				assertFalse(userSchema.getProperties().containsKey("clientSecret"));
				assertFalse(userSchema.getProperties().containsKey("access_token"));
				assertEquals(List.of("displayName"), userSchema.getRequired());
			});
	}

	@Test
	void openApiAutoConfigurationIgnoresMissingSpringDocClasspath() {
		this.contextRunner
			.withClassLoader(new FilteredClassLoader("org.springdoc", "io.swagger"))
			.withPropertyValues("enterprise.security.openapi.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.containsBean("sudarshanOpenApiSanitizer"));
			});
	}

	@Test
	void supportsOptionalRateLimiterAndAuthorizeCustomizerHooks() {
		this.contextRunner
			.withUserConfiguration(RateLimiterConfiguration.class, AuthorizeCustomizerConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = mockMvc(context);

				MvcResult customPublic = mvc.perform(get("/custom/open")).andReturn();
				assertEquals(200, customPublic.getResponse().getStatus());

				MvcResult throttled = mvc.perform(get("/api/private")
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + VALID_TOKEN)
					.header(CorrelationIdContext.HEADER_NAME, "sec-rate-limit")).andReturn();
				assertEquals("42", throttled.getResponse().getHeader(HttpHeaders.RETRY_AFTER));
				assertErrorResponse(throttled.getResponse(), 429, SecurityErrorCode.TOO_MANY_REQUESTS,
						"/api/private", "sec-rate-limit");
			});
	}

	@Test
	void rejectsUnsafePublicPathsAndInvalidCsrfModeWithoutEchoingValues() {
		for (String invalidPath : new String[] { "/**", "/*", "no-slash-secret", "/secret/../b", "/secret//b",
				"/secret?x=1", "/secret#frag" }) {
			this.contextRunner
				.withPropertyValues("enterprise.security.api.public-paths[0]=" + invalidPath)
				.run(context -> {
					Throwable failure = context.getStartupFailure();
					assertNotNull(failure, () -> "expected failure for public path " + invalidPath);
					assertTrue(failure.getMessage().contains(ValidationMessages.API_PUBLIC_PATHS_INVALID));
					if (!"/*".equals(invalidPath) && !"/**".equals(invalidPath)) {
						assertFalse(failure.getMessage().contains(invalidPath));
					}
				});
		}

		this.contextRunner
			.withPropertyValues("enterprise.security.api.csrf-mode=disabled")
			.run(context -> {
				Throwable failure = context.getStartupFailure();
				assertNotNull(failure);
				assertTrue(failure.getMessage().contains(ValidationMessages.INVALID_CSRF_MODE_VALUE));
				assertFalse(failure.getMessage().contains("disabled"));
			});
	}

	@Test
	void nonServletContextRegistersNoFilterChainBeans() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
					SudarshanErrorHandlingAutoConfiguration.class,
					SudarshanJwtAutoConfiguration.class,
					SudarshanSecurityFilterChainAutoConfiguration.class))
			.withPropertyValues(basicKeycloakProperties())
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.containsBean("sudarshanSecurityFilterChain"));
				assertFalse(context.containsBean("sudarshanCorsConfigurationSource"));
			});
	}

	@Test
	void applicationBeansOverrideFilterChainCorsAndJwtAuthenticationConverter() {
		this.contextRunner.withUserConfiguration(CustomSecurityBeans.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.containsBean("customCorsSource"));
			assertTrue(context.containsBean("customJwtAuthConverter"));
			assertTrue(context.containsBean("customFilterChain"));
			assertFalse(context.containsBean("sudarshanCorsConfigurationSource"));
			assertFalse(context.containsBean("sudarshanJwtAuthenticationConverter"));
			assertFalse(context.containsBean("sudarshanSecurityFilterChain"));
			assertSame(context.getBean("customFilterChain", SecurityFilterChain.class),
					context.getBean(SecurityFilterChain.class));
		});
	}

	private static MockMvc mockMvc(WebApplicationContext context) {
		CorrelationIdFilter correlationIdFilter = context.getBean(CorrelationIdFilter.class);
		Filter springSecurityFilterChain = context.getBean("springSecurityFilterChain", Filter.class);
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(correlationIdFilter, springSecurityFilterChain)
			.build();
	}

	private static String[] basicKeycloakProperties() {
		return new String[] {
				"enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=demo",
				"enterprise.security.keycloak.client-id=demo-api",
				"enterprise.security.keycloak.issuer-uri=" + DEFAULT_ISSUER
		};
	}

	private static void assertErrorResponse(MockHttpServletResponse response, int expectedStatus,
			SecurityErrorCode expectedCode, String expectedPath, String expectedCorrelationId,
			String... forbiddenFragments) throws Exception {
		assertEquals(expectedStatus, response.getStatus());
		assertNotNull(response.getContentType());
		assertTrue(MediaType.parseMediaType(response.getContentType()).isCompatibleWith(MediaType.APPLICATION_JSON));
		String body = response.getContentAsString(StandardCharsets.UTF_8);
		JsonNode json = JSON_MAPPER.readTree(body);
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
			assertFalse(body.contains(forbidden), () -> "response leaked " + forbidden + ": " + body);
		}
	}

	@SuppressWarnings({ "rawtypes", "unchecked" })
	private static OpenAPI sampleOpenApi() {
		OpenAPI openApi = new OpenAPI();
		Paths paths = new Paths();
		paths.addPathItem("/api/orders", new PathItem());
		paths.addPathItem("/internal/health", new PathItem());
		paths.addPathItem("/error", new PathItem());
		paths.addPathItem("/actuator/env", new PathItem());
		openApi.setPaths(paths);

		Schema userSchema = new Schema<>();
		Map<String, Schema> properties = new LinkedHashMap<>();
		properties.put("displayName", new StringSchema());
		properties.put("password", new StringSchema());
		properties.put("clientSecret", new StringSchema());
		properties.put("access_token", new StringSchema());
		userSchema.setProperties(properties);
		userSchema.setRequired(List.of("displayName", "password"));

		Components components = new Components();
		components.addSchemas("UserResponse", userSchema);
		components.addSchemas("InternalAdminPayload", new Schema<>());
		components.addSchemas("ClientSecret", new Schema<>());
		openApi.setComponents(components);
		return openApi;
	}

	@Configuration(proxyBeanMethods = false)
	static class TestJwtDecoderConfiguration {

		@Bean
		JwtDecoder jwtDecoder() {
			return token -> {
				if (VALID_TOKEN.equals(token)) {
					return Jwt.withTokenValue(VALID_TOKEN)
						.header("alg", "RS256")
						.header("typ", "JWT")
						.issuer(DEFAULT_ISSUER)
						.subject("alice")
						.audience(List.of("demo-api"))
						.issuedAt(Instant.now().minusSeconds(5))
						.expiresAt(Instant.now().plusSeconds(300))
						.claim("typ", "Bearer")
						.claim("azp", "demo-api")
						.claim("realm_access", Map.of("roles", List.of("reader")))
						.build();
				}
				throw new BadJwtException("jwt-decode-secret:" + token);
			};
		}

	}

	@RestController
	static class TestEndpointsController {

		@GetMapping("/public/ping")
		String ping() {
			return "pong";
		}

		@PostMapping("/public/webhook")
		String webhook() {
			return "hook-ok";
		}

		@GetMapping("/custom/open")
		String customOpen() {
			return "open-ok";
		}

		@GetMapping("/api/private")
		String privateGet(Authentication authentication, @AuthenticationPrincipal Jwt jwt) {
			SudarshanJwtAuthenticationToken token = assertInstanceOf(SudarshanJwtAuthenticationToken.class,
					authentication);
			assertEquals("alice", jwt.getSubject());
			return token.authenticationContext().subject() + "|"
					+ token.authenticationContext().clientId().orElse("") + "|"
					+ String.join(",", token.authenticationContext().roles());
		}

		@PostMapping("/api/private")
		String privatePost() {
			return "updated";
		}

		@GetMapping("/api/denied")
		String denied() {
			throw new AccessDeniedException("internal-denied-detail");
		}

		@GetMapping("/v3/api-docs")
		String docs() {
			return "docs-ok";
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class RateLimiterConfiguration {

		@Bean
		RateLimiter rateLimiter() {
			return request -> request.path().startsWith("/api/")
					? RateLimitDecision.deny(42L)
					: RateLimitDecision.allow();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class AuthorizeCustomizerConfiguration {

		@Bean
		AuthorizeHttpRequestsCustomizer customOpenPath() {
			return registry -> registry.requestMatchers("/custom/open").permitAll();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomSecurityBeans {

		@Bean
		CorsConfigurationSource customCorsSource() {
			UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
			source.registerCorsConfiguration("/**", new CorsConfiguration());
			return source;
		}

		@Bean
		SudarshanJwtAuthenticationConverter customJwtAuthConverter(
				com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory factory) {
			return new SudarshanJwtAuthenticationConverter(factory);
		}

		@Bean
		SecurityFilterChain customFilterChain(
				org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated()).build();
		}

	}

}
