package com.shvmpk.sudarshan.autoconfigure;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.identity.MfaEnforcementFilter;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyRule;
import com.shvmpk.sudarshan.keycloak.session.SessionPolicyConfig;
import com.shvmpk.sudarshan.keycloak.sso.KeycloakSsoService;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies modularity and disabled isolation for MFA, SSO, and identity federation
 * features (T6.4).
 */
class SudarshanEnterpriseIdentityAutoConfigurationTest {

	private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanErrorHandlingAutoConfiguration.class, SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
		.withPropertyValues("enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm");

	@Test
	void disabledEnterpriseIdentityFeaturesRegisterNoBeansOrFilters() {
		this.runner.run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(MfaPolicyEvaluator.class).isEmpty());
			assertTrue(context.getBeansOfType(KeycloakSsoService.class).isEmpty());
			assertTrue(context.getBeansOfType(SessionPolicyConfig.class).isEmpty());
			assertTrue(context.getBeansOfType(IdentityProviderRegistry.class).isEmpty());
		});
	}

	@Test
	void enabledEnterpriseIdentityFeaturesFailFastWithoutKeycloakModule() {
		this.runner
			.withClassLoader(
					new FilteredClassLoader(name -> "com.shvmpk.sudarshan.keycloak.KeycloakModule".equals(name)))
			.withPropertyValues("enterprise.security.mfa.enabled=true",
					"enterprise.security.authentication.sso.enabled=true",
					"enterprise.security.authentication.federation.enabled=true")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				assertTrue(context.getStartupFailure().getMessage().contains("security-keycloak"));
			});
	}

	@Test
	void mfaEnforcementFilterChallengesMissingMfaAndAllowsSatisfied() throws Exception {
		MfaPolicyRule rule = new MfaPolicyRule("stepup", Optional.empty(), Optional.empty(), Optional.empty(),
				Optional.empty(), Optional.of("ADMIN"), Optional.of("/api/sensitive"), Set.of("urn:mfa:loa2"),
				Set.of("otp"), Optional.empty());
		MfaEnforcementFilter filter = new MfaEnforcementFilter(new MfaPolicyEvaluator(List.of(rule)),
				new ErrorResponseWriter(), null, null, Optional.of("app"));

		try {
			Jwt weakJwt = Jwt.withTokenValue("t1")
				.header("alg", "RS256")
				.subject("alice")
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.claims(c -> c.putAll(Map.of("acr", "urn:pwd:loa1", "amr", List.of("pwd"))))
				.build();
			SecurityContextHolder.getContext()
				.setAuthentication(new SudarshanJwtAuthenticationToken(weakJwt, List.of(),
						AuthenticationContext.builder("alice").roles(List.of("ADMIN")).build()));

			MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/sensitive/keys");
			MockHttpServletResponse res = new MockHttpServletResponse();
			MockFilterChain chain = new MockFilterChain();
			filter.doFilter(req, res, chain);
			assertEquals(401, res.getStatus());
			assertTrue(res.getHeader(HttpHeaders.WWW_AUTHENTICATE).contains("insufficient_user_authentication"));
			assertTrue(res.getContentAsString().contains("MFA_REQUIRED"));

			Jwt strongJwt = Jwt.withTokenValue("t2")
				.header("alg", "RS256")
				.subject("alice")
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.claims(c -> c.putAll(Map.of("acr", "urn:mfa:loa2", "amr", List.of("pwd", "otp"))))
				.build();
			SecurityContextHolder.getContext()
				.setAuthentication(new SudarshanJwtAuthenticationToken(strongJwt, List.of(),
						AuthenticationContext.builder("alice").roles(List.of("ADMIN")).build()));
			MockHttpServletResponse okRes = new MockHttpServletResponse();
			filter.doFilter(req, okRes, new MockFilterChain());
			assertEquals(200, okRes.getStatus());
		}
		finally {
			SecurityContextHolder.clearContext();
		}
	}

}
