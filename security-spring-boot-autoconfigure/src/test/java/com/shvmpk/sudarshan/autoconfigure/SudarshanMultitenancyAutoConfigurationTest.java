package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.web.TenantAdminController;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;
import com.shvmpk.sudarshan.multitenancy.TenantContextHolder;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.validation.autoconfigure.ValidationAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class SudarshanMultitenancyAutoConfigurationTest {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(JacksonAutoConfiguration.class,
				HttpMessageConvertersAutoConfiguration.class, ValidationAutoConfiguration.class,
				WebMvcAutoConfiguration.class, SudarshanAutoConfiguration.class,
				SudarshanErrorHandlingAutoConfiguration.class, SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
		.withPropertyValues("enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm");

	@AfterEach
	void clear() {
		TenantContextHolder.clear();
	}

	@Test
	void disabledMultitenancyRegistersNoBeansOrControllers() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(TenantContextAccessor.class).isEmpty());
			assertTrue(context.getBeansOfType(TenantResolver.class).isEmpty());
			assertTrue(context.getBeansOfType(TenantLifecycleService.class).isEmpty());
			assertTrue(context.getBeansOfType(TenantAdminController.class).isEmpty());
			assertTrue(context.getBeansOfType(TenantAdministrationExecutor.class).isEmpty());
		});
	}

	@Test
	void tenantAdminLifecycleAndCrossTenantDenial() {
		this.contextRunner.withUserConfiguration(TenantAdminConfig.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.multitenancy.enabled=true",
					"enterprise.security.multitenancy.strategy=token-claims",
					"enterprise.security.multitenancy.claim-name=tenant_id")
			.run(context -> {
				assertNull(context.getStartupFailure());
				MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
				String body = """
						{
						  "tenantId": "tenant-a",
						  "displayName": "Tenant A",
						  "realmName": "realm-a",
						  "clientId": "client-a",
						  "config": {"region": "eu"}
						}
						""";

				// Platform admin (no ambient tenant) registers tenant-a
				mvc.perform(post("/api/admin/tenants").principal(token("platform-admin", "tenant-a", "tenant-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(body))
					.andExpect(status().isCreated())
					.andExpect(jsonPath("$.tenantId").value("tenant-a"))
					.andExpect(jsonPath("$.status").value("ACTIVE"));

				// Tenant-scoped caller for tenant-b cannot read tenant-a
				TenantContextHolder.runWith(TenantContext.of("tenant-b"), () -> {
					try {
						mvc.perform(
								get("/api/admin/tenants/tenant-a").principal(token("bob", "tenant-b", "tenant-admin")))
							.andExpect(status().isForbidden())
							.andExpect(jsonPath("$.error").value("TENANT_ACCESS_DENIED"));
					}
					catch (Exception ex) {
						throw new RuntimeException(ex);
					}
				});

				// Tenant-scoped caller cannot perform platform-wide listing
				TenantContextHolder.runWith(TenantContext.of("tenant-a"), () -> {
					try {
						mvc.perform(get("/api/admin/tenants").principal(token("alice", "tenant-a", "tenant-admin")))
							.andExpect(status().isForbidden())
							.andExpect(jsonPath("$.error").value("TENANT_ACCESS_DENIED"));
					}
					catch (Exception ex) {
						throw new RuntimeException(ex);
					}
				});

				// Platform admin lists and suspends tenant-a
				mvc.perform(get("/api/admin/tenants").principal(token("platform-admin", "tenant-a", "tenant-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.length()").value(1));

				mvc.perform(post("/api/admin/tenants/tenant-a/suspend")
					.principal(token("platform-admin", "tenant-a", "tenant-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.status").value("SUSPENDED"));
			});
	}

	private static SudarshanJwtAuthenticationToken token(String subject, String tenantId, String role) {
		Jwt jwt = Jwt.withTokenValue("tok")
			.header("alg", "RS256")
			.subject(subject)
			.issuedAt(NOW)
			.expiresAt(NOW.plusSeconds(300))
			.build();
		AuthenticationContext ctx = AuthenticationContext.builder(subject)
			.roles(List.of(role))
			.attributes(Map.of("tenant_id", tenantId))
			.build();
		return new SudarshanJwtAuthenticationToken(jwt, List.of(), ctx);
	}

	@Configuration(proxyBeanMethods = false)
	static class TenantAdminConfig {

		@Bean
		Clock clock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		TenantAdministrationPermissionResolver permissionResolver() {
			return op -> TenantAdministrationPermissionRequirement.of(Resource.of("tenant"), Action.of(op.name()),
					Permission.of("TENANT_ADMIN"));
		}

		@Bean
		AuthorizationContributor contributor() {
			return req -> req.requiredPermissions().contains(Permission.of("TENANT_ADMIN"))
					&& req.principal().roles().contains("tenant-admin") ? AuthorizationDecision.allow("TENANT_ADMIN_OK")
							: AuthorizationDecision.abstain("NO");
		}

		@Bean
		AuditPublisher auditPublisher() {
			List<AuditEvent> events = new ArrayList<>();
			return events::add;
		}

	}

}
