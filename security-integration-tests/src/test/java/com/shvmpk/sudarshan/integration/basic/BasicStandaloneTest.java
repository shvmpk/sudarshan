package com.shvmpk.sudarshan.integration.basic;

import com.shvmpk.sudarshan.autoconfigure.config.AuditProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MfaProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.integration.support.SudarshanTestProperties;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Verifies Basic standalone startup with a minimal starter-only consumer and a filtered
 * classpath that removes optional modules and optional libraries. No PostgreSQL, Redis,
 * OPA, or optional module class or bean may be required.
 */
class BasicStandaloneTest {

	private static final String PUBLIC_PING = "/public/ping";

	private static final String PRIVATE_API = "/api/private";

	@Test
	void startsWithOnlyBasicModulesAndRegistersNoOptionalOrInfrastructureBeans() {
		BasicStandaloneSupport.basicConsumerRunner()
			.withPropertyValues(SudarshanTestProperties.baseKeycloakProperties())
			.run(context -> {
				assertNull(context.getStartupFailure());
				SudarshanSecurityProperties properties = context.getBean(SudarshanSecurityProperties.class);
				assertEquals(Preset.BASIC, properties.getPreset());
				assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
				assertFalse(context.getBean(AuditProperties.class).isEnabled());
				assertFalse(context.getBean(PolicyProperties.class).isEnabled());
				assertFalse(context.getBean(MultitenancyProperties.class).isEnabled());
				assertFalse(context.getBean(MfaProperties.class).isEnabled());
				BasicStandaloneSupport.assertBasicOnlyClasspathAndBeans(context);
			});
	}

	@Test
	void deniesAnonymousRequestsByDefaultAndAllowsOnlyExplicitlyConfiguredPublicPaths() {
		BasicStandaloneSupport.basicConsumerRunner()
			.withPropertyValues(SudarshanTestProperties.baseKeycloakProperties())
			.withPropertyValues("enterprise.security.api.public-paths[0]=" + PUBLIC_PING)
			.run(context -> {
				assertNull(context.getStartupFailure());
				BasicStandaloneSupport.assertBasicOnlyClasspathAndBeans(context);
				MockMvc mvc = BasicStandaloneSupport.mockMvc(context);

				MvcResult anonymousGet = mvc.perform(get(PRIVATE_API)).andReturn();
				MockHttpServletResponse getResponse = anonymousGet.getResponse();
				BasicStandaloneSupport.assertSafeError(getResponse, 401, "AUTHENTICATION_REQUIRED", PRIVATE_API);
				assertEquals("Bearer", getResponse.getHeader(HttpHeaders.WWW_AUTHENTICATE));
				assertEquals("nosniff", getResponse.getHeader("X-Content-Type-Options"));
				assertNotNull(getResponse.getHeader("Content-Security-Policy"));

				MvcResult anonymousPost = mvc.perform(post(PRIVATE_API)).andReturn();
				BasicStandaloneSupport.assertSafeError(anonymousPost.getResponse(), 401, "AUTHENTICATION_REQUIRED",
						PRIVATE_API);

				MvcResult publicGet = mvc.perform(get(PUBLIC_PING)).andReturn();
				assertEquals(200, publicGet.getResponse().getStatus());
				assertEquals("pong", publicGet.getResponse().getContentAsString());
			});
	}

	@Test
	void deniedAnonymousRequestsDoNotEchoMalformedBearerTokens() throws Exception {
		BasicStandaloneSupport.basicConsumerRunner()
			.withPropertyValues(SudarshanTestProperties.baseKeycloakProperties())
			.withPropertyValues("enterprise.security.jwt.jwk-set-uri=https://keys.example.test/jwks")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = BasicStandaloneSupport.mockMvc(context);
				String malformedToken = "not-a-valid-jwt-secret";

				MockHttpServletResponse response = mvc
					.perform(get(PRIVATE_API).header(HttpHeaders.AUTHORIZATION, "Bearer " + malformedToken))
					.andReturn()
					.getResponse();
				BasicStandaloneSupport.assertSafeError(response, 401, "AUTHENTICATION_FAILED", PRIVATE_API);
				assertFalse(response.getContentAsString().contains(malformedToken),
						"error response must not echo bearer token material");
			});
	}

}
