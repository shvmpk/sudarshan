package com.shvmpk.sudarshan.autoconfigure;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.authorization.KeycloakRoleGrantExtractor;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.EndpointRoleRule;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.authorization.rbac.RoleHierarchyLink;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionMapping;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * Verifies endpoint and method RBAC enforcement through the real framework
 * filter chain and auto-configured authorization beans.
 */
class SudarshanRbacEndpointAuthorizationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private static final String DEFAULT_ISSUER = "https://keycloak.example.test/realms/demo";

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(
				SudarshanAutoConfiguration.class,
				SudarshanErrorHandlingAutoConfiguration.class,
				SudarshanJwtAutoConfiguration.class,
				SudarshanSecurityFilterChainAutoConfiguration.class,
				SudarshanOpenApiAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class,
				SecurityAutoConfiguration.class,
				ServletWebSecurityAutoConfiguration.class,
				SecurityFilterAutoConfiguration.class,
				WebMvcAutoConfiguration.class,
				HttpMessageConvertersAutoConfiguration.class,
				JacksonAutoConfiguration.class))
		.withUserConfiguration(TestJwtDecoderConfiguration.class, TestRbacConfiguration.class,
				TestRbacController.class)
		.withPropertyValues(basicKeycloakProperties())
		.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true");

	@Test
	void enforcesEndpointRulesForMultipleRolesHierarchyAndRoleProvenance() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			assertError(mvc.perform(get("/api/admin/report")).andReturn(), 401,
					SecurityErrorCode.AUTHENTICATION_REQUIRED);
			assertOk(mvc.perform(get("/api/admin/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(), "admin-ok");
			assertOk(mvc.perform(get("/api/manager/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(), "manager-ok");

			assertError(mvc.perform(get("/api/audit/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/audit/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertOk(mvc.perform(get("/api/audit/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("client-auditor"))).andReturn(), "audit-ok");

			assertOk(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("multi-role"))).andReturn(), "combined-ok");
			assertError(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-viewer"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertError(mvc.perform(get("/api/admin/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-viewer"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/audit/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("bad-token"))).andReturn(), 401,
					SecurityErrorCode.AUTHENTICATION_FAILED);
		});
	}

	@Test
	void enforcesMethodRoleChecksMappingsAndTenantScopedRoles() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			assertOk(mvc.perform(get("/api/method/admin")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(),
					"method-admin-ok");
			assertError(mvc.perform(get("/api/method/admin")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertOk(mvc.perform(get("/api/method/audit")
				.header(HttpHeaders.AUTHORIZATION, bearer("client-auditor"))).andReturn(),
					"method-audit-ok");
			assertError(mvc.perform(get("/api/method/audit")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(), "export-ok");
			assertOk(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-viewer"))).andReturn(), "export-ok");
			assertError(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/tenant-a")
				.header(HttpHeaders.AUTHORIZATION, bearer("tenant-admin"))).andReturn(), "tenant-ok");
			assertError(mvc.perform(get("/api/method/tenant-b")
				.header(HttpHeaders.AUTHORIZATION, bearer("tenant-admin"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/method/tenant-a")
				.header(HttpHeaders.AUTHORIZATION, bearer("realm-admin"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
		});
	}

	@Test
	void mappingAndHierarchyChangesInvalidateDecisionsBetweenRequests() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			RoleMappingRegistry registry = context.getBean(RoleMappingRegistry.class);
			MockMvc mvc = mockMvc(context);
			String viewerAuthorization = bearer("realm-viewer");

			assertOk(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), "export-ok");
			registry.unmapPermission(RolePermissionMapping.of(Role.realm("VIEWER"),
					Permission.of("REPORT_EXPORT")));
			assertError(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			registry.mapPermission(Role.realm("VIEWER"), Permission.of("REPORT_EXPORT"));
			assertOk(mvc.perform(get("/api/method/export")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), "export-ok");

			assertError(mvc.perform(get("/api/manager/report")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			RoleHierarchyLink viewerToManager = RoleHierarchyLink.of(Role.realm("VIEWER"),
					Role.realm("MANAGER"));
			registry.addHierarchy(viewerToManager);
			assertOk(mvc.perform(get("/api/manager/report")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), "manager-ok");
			registry.removeHierarchy(viewerToManager);
			assertError(mvc.perform(get("/api/manager/report")
				.header(HttpHeaders.AUTHORIZATION, viewerAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
		});
	}

	private static MockMvc mockMvc(WebApplicationContext context) {
		CorrelationIdFilter correlationIdFilter = context.getBean(CorrelationIdFilter.class);
		Filter springSecurityFilterChain = context.getBean("springSecurityFilterChain", Filter.class);
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(correlationIdFilter, springSecurityFilterChain)
			.build();
	}

	private static String bearer(String token) {
		return "Bearer " + token;
	}

	private static void assertOk(MvcResult result, String expectedBody) throws Exception {
		MockHttpServletResponse response = result.getResponse();
		assertEquals(200, response.getStatus(), "unexpected response status");
		assertEquals(expectedBody, response.getContentAsString(StandardCharsets.UTF_8));
	}

	private static void assertError(MvcResult result, int expectedStatus, SecurityErrorCode expectedCode)
			throws Exception {
		MockHttpServletResponse response = result.getResponse();
		assertEquals(expectedStatus, response.getStatus());
		String body = response.getContentAsString(StandardCharsets.UTF_8);
		JsonNode json = JSON_MAPPER.readTree(body);
		assertEquals(expectedCode.code(), json.get("error").asString());
		assertEquals(expectedCode.defaultMessage(), json.get("message").asString());
		assertFalse(body.contains("jwt-decode-secret"));
		assertFalse(body.contains("Access denied"));
	}

	private static String[] basicKeycloakProperties() {
		return new String[] {
				"enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=demo",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=" + DEFAULT_ISSUER
		};
	}

	private static AuthenticationContext principal(SudarshanJwtAuthenticationToken token) {
		return token.authenticationContext();
	}

	private static record TokenContext(AuthenticationContext principal, Jwt jwt) {
	}

	private static TokenContext tokenContext(Authentication authentication) {
		SudarshanJwtAuthenticationToken token = assertInstanceOf(SudarshanJwtAuthenticationToken.class,
				authentication);
		return new TokenContext(principal(token), token.getToken());
	}

	@Configuration(proxyBeanMethods = false)
	static class TestJwtDecoderConfiguration {

		@Bean
		JwtDecoder jwtDecoder() {
			return token -> switch (token) {
				case "realm-admin" -> jwt("realm-admin", "alice")
					.claim("realm_access", Map.of("roles", List.of("ADMIN")))
					.build();
				case "realm-auditor" -> jwt("realm-auditor", "bob")
					.claim("realm_access", Map.of("roles", List.of("AUDITOR")))
					.build();
				case "client-auditor" -> jwt("client-auditor", "carol")
					.claim("resource_access", Map.of("customer-api", Map.of("roles", List.of("AUDITOR"))))
					.build();
				case "realm-viewer" -> jwt("realm-viewer", "dave")
					.claim("realm_access", Map.of("roles", List.of("VIEWER")))
					.build();
				case "multi-role" -> jwt("multi-role", "erin")
					.claim("realm_access", Map.of("roles", List.of("VIEWER")))
					.claim("resource_access", Map.of("customer-api", Map.of("roles", List.of("AUDITOR"))))
					.build();
				case "tenant-admin" -> jwt("tenant-admin", "frank")
					.claim("realm_access", Map.of("roles", List.of("TENANT_ADMIN")))
					.build();
				default -> throw new BadJwtException("jwt-decode-secret:" + token);
			};
		}

		private static Jwt.Builder jwt(String tokenValue, String subject) {
			return Jwt.withTokenValue(tokenValue)
				.header("alg", "RS256")
				.header("typ", "JWT")
				.issuer(DEFAULT_ISSUER)
				.subject(subject)
				.audience(List.of("customer-api"))
				.issuedAt(Instant.now().minusSeconds(5))
				.expiresAt(Instant.now().plusSeconds(300))
				.claim("typ", "Bearer")
				.claim("azp", "customer-api");
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestRbacConfiguration {

		@Bean
		RoleMappingRegistry rbacRoleMappingRegistry() {
			DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
			Role admin = Role.realm("ADMIN");
			Role manager = Role.realm("MANAGER");
			Role viewer = Role.realm("VIEWER");
			registry.addHierarchy(admin, manager);
			registry.addHierarchy(manager, viewer);
			registry.mapPermission(viewer, Permission.of("REPORT_EXPORT"));
			registry.mapPermission(viewer, Permission.of("REPORT_READ"));
			registry.addHierarchy(RoleHierarchyLink.of(Role.realm("TENANT_ADMIN"),
					Role.realm("TENANT_VIEWER"), TenantContext.of("tenant-a")));
			registry.mapPermission(RolePermissionMapping.of(Role.realm("TENANT_VIEWER"),
					Permission.of("TENANT_REPORT_READ"), TenantContext.of("tenant-a")));
			return registry;
		}

		@Bean
		EndpointRoleRule realmAdminRule() {
			return EndpointRoleRule.builder("/api/admin/**")
				.requiredRoles(List.of(RoleRequirement.realm("ADMIN")))
				.build();
		}

		@Bean
		EndpointRoleRule managerRule() {
			return EndpointRoleRule.builder("/api/manager/**")
				.method("GET")
				.requiredRoles(List.of(RoleRequirement.realm("MANAGER")))
				.build();
		}

		@Bean
		EndpointRoleRule clientAuditorRule() {
			return EndpointRoleRule.builder("/api/audit/**")
				.method("GET")
				.requiredRoles(List.of(RoleRequirement.client("customer-api", "AUDITOR")))
				.build();
		}

		@Bean
		EndpointRoleRule combinedRule() {
			return EndpointRoleRule.builder("/api/combined/**")
				.requiredRoles(List.of(RoleRequirement.realm("VIEWER"),
						RoleRequirement.client("customer-api", "AUDITOR")))
				.build();
		}

	}

	@RestController
	static class TestRbacController {

		private static final Resource REPORT = Resource.of("report", "annual-2026");

		private final AuthorizationCoordinator coordinator;

		private final KeycloakRoleGrantExtractor roleGrantExtractor;

		private final RoleAuthorizationGuard roleAuthorizationGuard;

		TestRbacController(AuthorizationCoordinator coordinator,
				KeycloakRoleGrantExtractor roleGrantExtractor, RoleAuthorizationGuard roleAuthorizationGuard) {
			this.coordinator = coordinator;
			this.roleGrantExtractor = roleGrantExtractor;
			this.roleAuthorizationGuard = roleAuthorizationGuard;
		}

		@GetMapping("/api/admin/report")
		String adminReport() {
			return "admin-ok";
		}

		@GetMapping("/api/manager/report")
		String managerReport() {
			return "manager-ok";
		}

		@GetMapping("/api/audit/report")
		String auditReport() {
			return "audit-ok";
		}

		@GetMapping("/api/combined/report")
		String combinedReport() {
			return "combined-ok";
		}

		@GetMapping("/api/method/admin")
		String methodAdmin(Authentication authentication) {
			TokenContext token = tokenContext(authentication);
			List<RoleGrant> grants = List.copyOf(this.roleGrantExtractor.resolve(token.principal(), token.jwt()));
			this.roleAuthorizationGuard.check(token.principal(), REPORT, Action.of("READ"), grants,
					List.of(RoleRequirement.realm("ADMIN")));
			return "method-admin-ok";
		}

		@GetMapping("/api/method/audit")
		String methodAudit(Authentication authentication) {
			TokenContext token = tokenContext(authentication);
			List<RoleGrant> grants = List.copyOf(this.roleGrantExtractor.resolve(token.principal(), token.jwt()));
			this.roleAuthorizationGuard.check(token.principal(), REPORT, Action.of("READ"), grants,
					List.of(RoleRequirement.client("customer-api", "AUDITOR")));
			return "method-audit-ok";
		}

		@GetMapping("/api/method/export")
		String methodExport(Authentication authentication) {
			TokenContext token = tokenContext(authentication);
			AuthorizationRequest.Builder builder = AuthorizationRequest.builder(token.principal(), REPORT,
					Action.of("EXPORT"));
			RbacAuthorizationAttributes.roleGrants(builder,
					this.roleGrantExtractor.resolve(token.principal(), token.jwt()));
			builder.requiredPermission(Permission.of("REPORT_EXPORT"));
			AuthorizationDecision decision = this.coordinator.authorize(builder.build());
			if (decision == null || !decision.isAllowed()) {
				throw new AccessDeniedException("Access denied");
			}
			return "export-ok";
		}

		@GetMapping("/api/method/tenant-a")
		String methodTenantA(Authentication authentication) {
			return checkTenant(authentication, "tenant-a");
		}

		@GetMapping("/api/method/tenant-b")
		String methodTenantB(Authentication authentication) {
			return checkTenant(authentication, "tenant-b");
		}

		private String checkTenant(Authentication authentication, String tenantId) {
			TokenContext token = tokenContext(authentication);
			List<RoleGrant> grants = List.copyOf(this.roleGrantExtractor.resolve(token.principal(), token.jwt()));
			TenantContext tenant = TenantContext.of(tenantId);
			this.roleAuthorizationGuard.check(token.principal(), REPORT, Action.of("READ"), tenant, grants,
					List.of(RoleRequirement.realm("TENANT_VIEWER").atTenant(tenant)));
			return "tenant-ok";
		}

	}

}
