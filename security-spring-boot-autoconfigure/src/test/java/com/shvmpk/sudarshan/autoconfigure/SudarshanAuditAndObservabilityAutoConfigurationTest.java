package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.shvmpk.sudarshan.audit.AuditExportService;
import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.audit.web.AuditAdminController;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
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
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;
import com.shvmpk.sudarshan.core.observability.SecurityTracer;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.validation.autoconfigure.ValidationAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class SudarshanAuditAndObservabilityAutoConfigurationTest {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
		.withConfiguration(
				AutoConfigurations.of(JacksonAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class,
						ValidationAutoConfiguration.class, WebMvcAutoConfiguration.class,
						SudarshanAutoConfiguration.class, SudarshanErrorHandlingAutoConfiguration.class,
						SudarshanOptionalFeatureAutoConfiguration.class, SudarshanObservabilityAutoConfiguration.class))
		.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
		.withPropertyValues("enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm");

	@Test
	void disabledAuditMetricsAndTracingRegisterZeroBeans() {
		this.runner.withUserConfiguration(ObservabilityBackingConfig.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(AuditStore.class).isEmpty());
			assertTrue(context.getBeansOfType(AuditPublisher.class).isEmpty());
			assertTrue(context.getBeansOfType(AuditExportService.class).isEmpty());
			assertTrue(context.getBeansOfType(AuditAdministrationExecutor.class).isEmpty());
			assertTrue(context.getBeansOfType(AuditAdminController.class).isEmpty());
			assertTrue(context.getBeansOfType(SecurityMetrics.class).isEmpty());
			assertTrue(context.getBeansOfType(SecurityTracer.class).isEmpty());
		});
	}

	@Test
	void metricsEnforceNonPiiLabelsAndTracerAllowlistsTags() {
		this.runner.withUserConfiguration(ObservabilityBackingConfig.class)
			.withPropertyValues("enterprise.security.observability.metrics.enabled=true",
					"enterprise.security.observability.tracing.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				SecurityMetrics metrics = context.getBean(SecurityMetrics.class);
				MeterRegistry registry = context.getBean(MeterRegistry.class);
				metrics.recordAuthenticationSuccess("keycloak");
				metrics.recordAuthorizationDenied("missing_permission");
				metrics.recordPolicyEvaluation("internal", "allow", Duration.ofMillis(5));
				metrics.recordAuditFailure("sink_write");
				assertEquals(1.0,
						registry.counter("sudarshan.authentication.total", "provider", "keycloak", "outcome", "success")
							.count());
				assertEquals(1.0,
						registry.counter("sudarshan.authorization.denied.total", "reason", "missing_permission")
							.count());
				assertEquals(1.0, registry.counter("sudarshan.audit.failures.total", "stage", "sink_write").count());
				registry.getMeters().forEach(meter -> meter.getId().getTags().forEach(tag -> {
					assertFalse(tag.getKey().contains("user"));
					assertFalse(tag.getKey().contains("token"));
					assertFalse(tag.getKey().contains("secret"));
				}));

				SecurityTracer securityTracer = context.getBean(SecurityTracer.class);
				Span span = context.getBean(Span.class);
				String result = securityTracer.trace("sudarshan.policy.eval",
						Map.of("provider", "opa", "token", "secret-jwt", "userId", "alice"), () -> "ok");
				assertEquals("ok", result);
				verify(span).tag("provider", "opa");
				verify(span, never()).tag(Mockito.eq("token"), anyString());
				verify(span, never()).tag(Mockito.eq("userId"), anyString());
				verify(span).end();
			});
	}

	@Test
	void auditAdminEndpointsSearchExportVerifyAndBlockCrossTenantAccess() {
		this.runner.withUserConfiguration(AuditAdminConfig.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.audit.enabled=true", "enterprise.security.audit.async=false")
			.run(context -> {
				assertNull(context.getStartupFailure());
				AuditStore store = context.getBean(AuditStore.class);
				store.write(AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
					.tenantId("tenant-a")
					.actorId("alice")
					.timestamp(NOW)
					.build());
				store.write(AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
					.tenantId("tenant-b")
					.actorId("bob")
					.timestamp(NOW)
					.build());

				MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
				// Tenant-a admin sees only tenant-a events
				mvc.perform(get("/api/admin/audit/events").principal(token("alice", "audit-admin")))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.length()").value(1))
					.andExpect(jsonPath("$[0].tenantId").value("tenant-a"));

				// Tenant-a admin blocked from querying tenant-b
				mvc.perform(get("/api/admin/audit/events").param("tenantId", "tenant-b")
					.principal(token("alice", "audit-admin")))
					.andExpect(status().isForbidden())
					.andExpect(jsonPath("$.error").value("TENANT_ACCESS_DENIED"));

				// Export CSV works for tenant-a
				mvc.perform(
						get("/api/admin/audit/export").param("format", "csv").principal(token("alice", "audit-admin")))
					.andExpect(status().isOk());

				// Platform-wide verify blocked for tenant-scoped caller
				mvc.perform(get("/api/admin/audit/verify").principal(token("alice", "audit-admin")))
					.andExpect(status().isForbidden())
					.andExpect(jsonPath("$.error").value("TENANT_ACCESS_DENIED"));
			});
	}

	private static SudarshanJwtAuthenticationToken token(String subject, String role) {
		Jwt jwt = Jwt.withTokenValue("tok")
			.header("alg", "RS256")
			.subject(subject)
			.issuedAt(NOW)
			.expiresAt(NOW.plusSeconds(300))
			.build();
		return new SudarshanJwtAuthenticationToken(jwt, List.of(),
				AuthenticationContext.builder(subject).roles(List.of(role)).build());
	}

	@Configuration(proxyBeanMethods = false)
	static class ObservabilityBackingConfig {

		@Bean
		MeterRegistry meterRegistry() {
			return new SimpleMeterRegistry();
		}

		@Bean
		Span mockSpan() {
			Span span = Mockito.mock(Span.class);
			when(span.name(anyString())).thenReturn(span);
			when(span.tag(anyString(), anyString())).thenReturn(span);
			when(span.start()).thenReturn(span);
			return span;
		}

		@Bean
		Tracer mockTracer(Span mockSpan) {
			Tracer tracer = Mockito.mock(Tracer.class);
			when(tracer.nextSpan()).thenReturn(mockSpan);
			when(tracer.withSpan(mockSpan)).thenReturn(Mockito.mock(Tracer.SpanInScope.class));
			return tracer;
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class AuditAdminConfig {

		@Bean
		Clock clock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		TenantContextAccessor tenantContextAccessor() {
			return () -> Optional.of(TenantContext.of("tenant-a"));
		}

		@Bean
		AuditAdministrationPermissionResolver permissionResolver() {
			return op -> AuditAdministrationPermissionRequirement.of(Resource.of("audit"), Action.of(op.name()),
					Permission.of("AUDIT_ADMIN"));
		}

		@Bean
		AuthorizationContributor contributor() {
			return req -> req.requiredPermissions().contains(Permission.of("AUDIT_ADMIN"))
					&& req.principal().roles().contains("audit-admin") ? AuthorizationDecision.allow("OK")
							: AuthorizationDecision.abstain("NO");
		}

	}

}
