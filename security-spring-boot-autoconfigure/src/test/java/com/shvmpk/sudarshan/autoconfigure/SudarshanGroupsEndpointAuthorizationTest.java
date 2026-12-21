package com.shvmpk.sudarshan.autoconfigure;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.EndpointGroupRule;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.groups.GroupHierarchyLink;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupMembership;
import com.shvmpk.sudarshan.authorization.groups.GroupMembershipSource;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionMapping;
import com.shvmpk.sudarshan.authorization.groups.GroupRequirement;
import com.shvmpk.sudarshan.authorization.groups.GroupRoleMapping;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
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
 * Verifies endpoint and method group enforcement through the real framework
 * filter chain and auto-configured group-authorization beans, including
 * nested/inherited groups, group mappings, tenant isolation, and live
 * membership or mapping changes.
 */
class SudarshanGroupsEndpointAuthorizationTest {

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
		.withUserConfiguration(TestJwtDecoderConfiguration.class, TestGroupsConfiguration.class,
				TestGroupsController.class)
		.withPropertyValues(basicKeycloakProperties())
		.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.groups.enabled=true");

	@Test
	void enforcesEndpointRulesForNestedInheritedAndCombinedGroups() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			assertError(mvc.perform(get("/api/finance/report")).andReturn(), 401,
					SecurityErrorCode.AUTHENTICATION_REQUIRED);
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-accounts"))).andReturn(), "finance-ok");
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(), "finance-ok");
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("accounts-member"))).andReturn(), "finance-ok");
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("no-groups"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/auditor/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), "auditor-ok");
			assertError(mvc.perform(get("/api/auditor/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-auditor"))).andReturn(), "combined-ok");
			assertError(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/combined/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, bearer("bad-token"))).andReturn(), 401,
					SecurityErrorCode.AUTHENTICATION_FAILED);
		});
	}

	@Test
	void enforcesMethodGroupChecksMappingsAndTenantIsolation() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);

			assertOk(mvc.perform(get("/api/method/group")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(),
					"method-group-ok");
			assertOk(mvc.perform(get("/api/method/group")
				.header(HttpHeaders.AUTHORIZATION, bearer("accounts-member"))).andReturn(),
					"method-group-ok");
			assertError(mvc.perform(get("/api/method/group")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/mapped-role")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(),
					"method-role-ok");
			assertError(mvc.perform(get("/api/method/mapped-role")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/mapped-permission")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(),
					"method-permission-ok");
			assertError(mvc.perform(get("/api/method/mapped-permission")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/tenant-a")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(),
					"tenant-tenant-a-ok");
			assertError(mvc.perform(get("/api/method/tenant-b")
				.header(HttpHeaders.AUTHORIZATION, bearer("finance-member"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			assertError(mvc.perform(get("/api/method/tenant-a")
				.header(HttpHeaders.AUTHORIZATION, bearer("auditor"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			assertOk(mvc.perform(get("/api/method/tenant-membership-a")
				.header(HttpHeaders.AUTHORIZATION, bearer("no-groups"))).andReturn(),
					"tenant-membership-tenant-a-ok");
			assertError(mvc.perform(get("/api/method/tenant-membership-b")
				.header(HttpHeaders.AUTHORIZATION, bearer("no-groups"))).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
		});
	}

	@Test
	void liveMembershipAndMappingChangesAreReflectedBetweenRequests() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);
			GroupMappingRegistry registry = context.getBean(GroupMappingRegistry.class);
			MutableGroupMembershipSource membershipSource = context.getBean(MutableGroupMembershipSource.class);
			String financeAuthorization = bearer("finance-member");
			String accountsAuthorization = bearer("accounts-member");
			String noGroupsAuthorization = bearer("no-groups");

			// Membership changes from a trusted source are observed on the next request.
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, noGroupsAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			membershipSource.set(List.of(GroupMembership.of("/finance")));
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, noGroupsAuthorization)).andReturn(), "finance-ok");
			membershipSource.clear();
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, noGroupsAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);

			// Permission and role mapping changes are reflected on the next request.
			assertOk(mvc.perform(get("/api/method/mapped-permission")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(),
					"method-permission-ok");
			registry.unmapPermission(GroupPermissionMapping.of(Group.of("/finance"),
					Permission.of("REPORT_READ")));
			assertError(mvc.perform(get("/api/method/mapped-permission")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			registry.mapPermission(Group.of("/finance"), Permission.of("REPORT_READ"));
			assertOk(mvc.perform(get("/api/method/mapped-permission")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(),
					"method-permission-ok");

			assertOk(mvc.perform(get("/api/method/mapped-role")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(),
					"method-role-ok");
			registry.unmapRole(GroupRoleMapping.of(Group.of("/finance"), Role.configured("FINANCE_VIEWER")));
			assertError(mvc.perform(get("/api/method/mapped-role")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			registry.mapRole(Group.of("/finance"), Role.configured("FINANCE_VIEWER"));
			assertOk(mvc.perform(get("/api/method/mapped-role")
				.header(HttpHeaders.AUTHORIZATION, financeAuthorization)).andReturn(),
					"method-role-ok");

			// Hierarchy changes affect inherited endpoint membership between requests.
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, accountsAuthorization)).andReturn(), "finance-ok");
			GroupHierarchyLink accountsToFinance = GroupHierarchyLink.of(Group.of("/accounts"),
					Group.of("/finance"));
			registry.removeHierarchy(accountsToFinance);
			assertError(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, accountsAuthorization)).andReturn(), 403,
					SecurityErrorCode.FORBIDDEN);
			registry.addHierarchy(accountsToFinance);
			assertOk(mvc.perform(get("/api/finance/report")
				.header(HttpHeaders.AUTHORIZATION, accountsAuthorization)).andReturn(), "finance-ok");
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

	private static final class MutableGroupMembershipSource implements GroupMembershipSource {

		private final AtomicReference<Collection<GroupMembership>> memberships = new AtomicReference<>(List.of());

		@Override
		public Collection<GroupMembership> resolve(AuthorizationRequest request) {
			return this.memberships.get();
		}

		void set(Collection<GroupMembership> memberships) {
			this.memberships.set(List.copyOf(memberships));
		}

		void clear() {
			this.memberships.set(List.of());
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestJwtDecoderConfiguration {

		@Bean
		JwtDecoder jwtDecoder() {
			return token -> switch (token) {
				case "finance-accounts" -> jwt("finance-accounts", "alice")
					.claim("groups", List.of("/finance/accounts"))
					.build();
				case "finance-member" -> jwt("finance-member", "bob")
					.claim("groups", List.of("/finance"))
					.build();
				case "accounts-member" -> jwt("accounts-member", "carol")
					.claim("groups", List.of("/accounts"))
					.build();
				case "auditor" -> jwt("auditor", "dave")
					.claim("groups", List.of("AUDITOR"))
					.build();
				case "finance-auditor" -> jwt("finance-auditor", "erin")
					.claim("groups", List.of("/finance", "AUDITOR"))
					.build();
				case "no-groups" -> jwt("no-groups", "frank").build();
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
	static class TestGroupsConfiguration {

		@Bean
		GroupMappingRegistry groupMappingRegistry() {
			DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
			TenantContext tenantA = TenantContext.of("tenant-a");
			Group accounts = Group.of("/accounts");
			Group finance = Group.of("/finance");
			registry.addHierarchy(accounts, finance);
			registry.mapRole(finance, Role.configured("FINANCE_VIEWER"));
			registry.mapPermission(finance, Permission.of("REPORT_READ"));
			registry.mapRole(GroupRoleMapping.of(finance, Role.configured("TENANT_VIEWER"), tenantA));
			registry.mapPermission(GroupPermissionMapping.of(finance,
					Permission.of("TENANT_REPORT_READ"), tenantA));
			return registry;
		}

		@Bean
		EndpointGroupRule financeEndpointRule() {
			return EndpointGroupRule.builder("/api/finance/**")
				.method("GET")
				.requiredGroup(GroupRequirement.group("/finance"))
				.build();
		}

		@Bean
		EndpointGroupRule auditorEndpointRule() {
			return EndpointGroupRule.builder("/api/auditor/**")
				.method("GET")
				.requiredGroup(GroupRequirement.group("AUDITOR"))
				.build();
		}

		@Bean
		EndpointGroupRule combinedEndpointRule() {
			return EndpointGroupRule.builder("/api/combined/**")
				.requiredGroups(List.of(GroupRequirement.group("/finance"),
						GroupRequirement.group("AUDITOR")))
				.build();
		}

		@Bean
		MutableGroupMembershipSource mutableGroupMembershipSource() {
			return new MutableGroupMembershipSource();
		}

	}

	@RestController
	static class TestGroupsController {

		private static final Resource REPORT = Resource.of("report", "annual-2026");

		private static final Action READ = Action.of("READ");

		private static final TenantContext TENANT_A = TenantContext.of("tenant-a");

		private final GroupAuthorizationGuard groupAuthorizationGuard;

		TestGroupsController(GroupAuthorizationGuard groupAuthorizationGuard) {
			this.groupAuthorizationGuard = groupAuthorizationGuard;
		}

		@GetMapping("/api/finance/report")
		String financeReport() {
			return "finance-ok";
		}

		@GetMapping("/api/auditor/report")
		String auditorReport() {
			return "auditor-ok";
		}

		@GetMapping("/api/combined/report")
		String combinedReport() {
			return "combined-ok";
		}

		@GetMapping("/api/method/group")
		String methodGroup(Authentication authentication) {
			AuthenticationContext principal = principal(authentication);
			this.groupAuthorizationGuard.check(principal, REPORT, READ,
					List.of(GroupRequirement.group("/finance")));
			return "method-group-ok";
		}

		@GetMapping("/api/method/mapped-role")
		String methodMappedRole(Authentication authentication) {
			AuthenticationContext principal = principal(authentication);
			AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal, REPORT, READ);
			RbacAuthorizationAttributes.requiredRoles(request,
					List.of(RoleRequirement.configured("FINANCE_VIEWER")));
			requireAllowed(this.groupAuthorizationGuard.authorize(request.build(),
					List.of(GroupRequirement.group("/finance"))));
			return "method-role-ok";
		}

		@GetMapping("/api/method/mapped-permission")
		String methodMappedPermission(Authentication authentication) {
			AuthenticationContext principal = principal(authentication);
			AuthorizationRequest request = AuthorizationRequest.builder(principal, REPORT, READ)
				.requiredPermission(Permission.of("REPORT_READ"))
				.build();
			requireAllowed(this.groupAuthorizationGuard.authorize(request,
					List.of(GroupRequirement.group("/finance"))));
			return "method-permission-ok";
		}

		@GetMapping("/api/method/tenant-a")
		String methodTenantA(Authentication authentication) {
			return checkTenant(authentication, TENANT_A);
		}

		@GetMapping("/api/method/tenant-b")
		String methodTenantB(Authentication authentication) {
			return checkTenant(authentication, TenantContext.of("tenant-b"));
		}

		@GetMapping("/api/method/tenant-membership-a")
		String methodTenantMembershipA(Authentication authentication) {
			return checkTenantMembership(authentication, TENANT_A);
		}

		@GetMapping("/api/method/tenant-membership-b")
		String methodTenantMembershipB(Authentication authentication) {
			return checkTenantMembership(authentication, TenantContext.of("tenant-b"));
		}

		private String checkTenant(Authentication authentication, TenantContext tenant) {
			AuthenticationContext principal = principal(authentication);
			AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal, REPORT, READ)
				.tenant(tenant);
			RbacAuthorizationAttributes.requiredRoles(request,
					List.of(RoleRequirement.configured("TENANT_VIEWER").atTenant(TENANT_A)));
			request.requiredPermission(Permission.of("TENANT_REPORT_READ"));
			requireAllowed(this.groupAuthorizationGuard.authorize(request.build(),
					List.of(GroupRequirement.group("/finance").atTenant(TENANT_A))));
			return "tenant-" + tenant.tenantId() + "-ok";
		}

		private String checkTenantMembership(Authentication authentication, TenantContext tenant) {
			AuthenticationContext principal = principal(authentication);
			this.groupAuthorizationGuard.check(principal, REPORT, READ, tenant,
					List.of(GroupMembership.of("/finance").atTenant(TENANT_A)),
					List.of(GroupRequirement.group("/finance").atTenant(TENANT_A)));
			return "tenant-membership-" + tenant.tenantId() + "-ok";
		}

		private static AuthenticationContext principal(Authentication authentication) {
			SudarshanJwtAuthenticationToken token = assertInstanceOf(SudarshanJwtAuthenticationToken.class,
					authentication);
			return token.authenticationContext();
		}

		private static void requireAllowed(AuthorizationDecision decision) {
			if (decision == null || !decision.isAllowed()) {
				throw new AccessDeniedException("Access denied");
			}
		}

	}

}
