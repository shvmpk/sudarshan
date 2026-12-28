package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.policy.web.PolicyAdminController;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.policy.InMemoryPolicyStorage;
import com.shvmpk.sudarshan.policy.PolicyManager;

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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class SudarshanPolicyAdministrationApiTest {

	private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");

	private static final String CREATE_BODY = """
			{
			  "policyId": "pol-invoice",
			  "name": "Invoice Policy",
			  "tenantId": "tenant-a",
			  "priority": 10,
			  "effect": "ALLOW",
			  "specification": {
			    "rules": [
			      {
			        "permission": "invoice:read"
			      }
			    ]
			  }
			}
			""";

	private static final String UPDATE_BODY = """
			{
			  "policyId": "pol-invoice",
			  "name": "Invoice Policy v2",
			  "tenantId": "tenant-a",
			  "priority": 20,
			  "effect": "DENY",
			  "specification": {
			    "rules": [
			      {
			        "permission": "invoice:read"
			      }
			    ]
			  }
			}
			""";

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

	@Test
	void disabledPolicyExposesNoAdminBeansOrControllers() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(PolicyAdminController.class).isEmpty());
			assertTrue(context.getBeansOfType(PolicyAdministrationExecutor.class).isEmpty());
			assertTrue(context.getBeansOfType(PolicyManager.class).isEmpty());
		});
	}

	@Test
	void lifecycleSimulationAuditAndAuthorizationEnforcedEndToEnd() {
		this.contextRunner.withUserConfiguration(AdminTestConfiguration.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom")
			.run(context -> {
				assertNull(context.getStartupFailure());
				RecordingAuditPublisher audit = context.getBean(RecordingAuditPublisher.class);
				MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

				// Anonymous denied 401
				mvc.perform(post("/api/admin/policies").contentType(MediaType.APPLICATION_JSON).content(CREATE_BODY))
					.andExpect(status().isUnauthorized())
					.andExpect(jsonPath("$.error").value("AUTHENTICATION_REQUIRED"));

				// Non-admin denied 403 + audit event
				mvc.perform(post("/api/admin/policies").principal(token("bob", "viewer"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(CREATE_BODY))
					.andExpect(status().isForbidden())
					.andExpect(jsonPath("$.error").value("FORBIDDEN"));
				assertTrue(audit.events.stream().anyMatch(e -> e.outcome() == AuditOutcome.DENIED));

				// Cross-tenant admin attempt denied 403 TENANT_ACCESS_DENIED
				String wrongTenantBody = CREATE_BODY.replace("\"tenant-a\"", "\"tenant-b\"");
				mvc.perform(post("/api/admin/policies").principal(token("alice", "policy-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(wrongTenantBody))
					.andExpect(status().isForbidden())
					.andExpect(jsonPath("$.error").value("TENANT_ACCESS_DENIED"));

				// Admin create v1 active
				mvc.perform(post("/api/admin/policies").principal(token("alice", "policy-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(CREATE_BODY))
					.andExpect(status().isCreated())
					.andExpect(jsonPath("$.policyId").value("pol-invoice"))
					.andExpect(jsonPath("$.version").value(1))
					.andExpect(jsonPath("$.active").value(true));

				// Append inactive v2
				mvc.perform(post("/api/admin/policies/pol-invoice/versions").principal(token("alice", "policy-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(UPDATE_BODY))
					.andExpect(status().isCreated())
					.andExpect(jsonPath("$.version").value(2))
					.andExpect(jsonPath("$.active").value(false));

				// List history ascending
				mvc.perform(get("/api/admin/policies/pol-invoice/versions").principal(token("alice", "policy-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.length()").value(2));

				// Activate v2 and rollback to v1
				mvc.perform(post("/api/admin/policies/pol-invoice/versions/2/activate")
					.principal(token("alice", "policy-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.version").value(2))
					.andExpect(jsonPath("$.active").value(true));

				mvc.perform(post("/api/admin/policies/pol-invoice/versions/1/rollback")
					.principal(token("alice", "policy-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.version").value(1))
					.andExpect(jsonPath("$.active").value(true));

				// Simulate candidate without side effect
				String simBody = """
						{
						  "candidate": %s,
						  "request": {
						    "principal": { "subject": "charlie" },
						    "resourceType": "invoice",
						    "action": "READ",
						    "requiredPermissions": ["invoice:read"],
						    "tenantId": "tenant-a"
						  }
						}
						""".formatted(UPDATE_BODY);
				mvc.perform(post("/api/admin/policies/simulate").principal(token("alice", "policy-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(simBody)).andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("DENY"));

				// Live policy is still v1 ALLOW
				mvc.perform(get("/api/admin/policies/pol-invoice").principal(token("alice", "policy-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.effect").value("ALLOW"))
					.andExpect(jsonPath("$.version").value(1));

				// Declarative policy test suite
				String testBody = """
						{
						  "candidate": %s,
						  "testCases": [
						    {
						      "name": "allows-read",
						      "request": {
						        "principal": { "subject": "charlie" },
						        "resourceType": "invoice",
						        "action": "READ",
						        "requiredPermissions": ["invoice:read"],
						        "tenantId": "tenant-a"
						      },
						      "expectedOutcome": "ALLOW"
						    }
						  ]
						}
						""".formatted(CREATE_BODY);
				mvc.perform(post("/api/admin/policies/test").principal(token("alice", "policy-admin"))
					.contentType(MediaType.APPLICATION_JSON)
					.content(testBody)).andExpect(status().isOk()).andExpect(jsonPath("$.passed").value(true));

				// Deactivate & delete
				mvc.perform(
						post("/api/admin/policies/pol-invoice/deactivate").principal(token("alice", "policy-admin")))
					.andExpect(status().isNoContent());

				// Mutating write fails closed 503 when audit fails
				audit.fail.set(true);
				mvc.perform(delete("/api/admin/policies/pol-invoice").principal(token("alice", "policy-admin")))
					.andExpect(status().isServiceUnavailable())
					.andExpect(jsonPath("$.error").value("AUDIT_FAILURE"));
				audit.fail.set(false);

				mvc.perform(delete("/api/admin/policies/pol-invoice").principal(token("alice", "policy-admin")))
					.andExpect(status().isNoContent());
				assertFalse(audit.events.isEmpty());
			});
	}

	private static SudarshanJwtAuthenticationToken token(String subject, String... roles) {
		Jwt jwt = Jwt.withTokenValue("test-token-value")
			.header("alg", "RS256")
			.subject(subject)
			.issuedAt(NOW)
			.expiresAt(NOW.plusSeconds(300))
			.build();
		AuthenticationContext ctx = AuthenticationContext.builder(subject).roles(List.of(roles)).build();
		return new SudarshanJwtAuthenticationToken(jwt, List.of(), ctx);
	}

	@Configuration(proxyBeanMethods = false)
	static class AdminTestConfiguration {

		@Bean
		Clock testClock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		PolicyStorage storage(Clock testClock) {
			return new InMemoryPolicyStorage(testClock);
		}

		@Bean
		TenantContextAccessor tenantContextAccessor() {
			return () -> Optional.of(TenantContext.of("tenant-a"));
		}

		@Bean
		PolicyAdministrationPermissionResolver permissionResolver() {
			return op -> PolicyAdministrationPermissionRequirement.of(Resource.of("policy"), Action.of(op.name()),
					Permission.of("POLICY_ADMIN"));
		}

		@Bean
		AuthorizationContributor adminContributor() {
			return request -> {
				if (request.requiredPermissions().contains(Permission.of("POLICY_ADMIN"))) {
					return request.principal().roles().contains("policy-admin")
							? AuthorizationDecision.allow("ADMIN_ROLE")
							: AuthorizationDecision.deny("ADMIN_ROLE_MISSING");
				}
				return AuthorizationDecision.abstain("NOT_ADMIN_REQ");
			};
		}

		@Bean
		RecordingAuditPublisher auditPublisher() {
			return new RecordingAuditPublisher();
		}

	}

	static final class RecordingAuditPublisher implements AuditPublisher {

		final List<AuditEvent> events = new ArrayList<>();

		final AtomicBoolean fail = new AtomicBoolean(false);

		@Override
		public void publish(AuditEvent event) {
			if (this.fail.get()) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
			}
			this.events.add(event);
		}

	}

}
