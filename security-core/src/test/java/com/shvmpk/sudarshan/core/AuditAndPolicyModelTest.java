package com.shvmpk.sudarshan.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

@SuppressWarnings("unchecked")
class AuditAndPolicyModelTest {

	@Test
	void auditEventGeneratesSafeIdentityAndCopiesMetadataDeeply() {
		List<String> entries = new ArrayList<>(List.of("safe-entry"));
		Map<String, Object> nested = new LinkedHashMap<>();
		nested.put("fields", entries);
		Map<String, Object> metadata = new LinkedHashMap<>();
		metadata.put("details", nested);
		Instant before = Instant.now();

		AuditEvent event = AuditEvent.builder(AuditCategory.AUTHORIZATION, "ACCESS_DENIED", AuditOutcome.DENIED)
				.actorId("user-42")
				.target("/api/reports")
				.tenantId("tenant-1")
				.applicationId("reporting")
				.sourceIp("203.0.113.10")
				.correlationId(CorrelationId.generate())
				.metadata(metadata)
				.build();
		Instant after = Instant.now();

		entries.add("mutated-after-build");
		metadata.put("secret", "must-not-leak");

		assertNotNull(event.eventId());
		assertFalse(event.eventId().isBlank());
		assertFalse(event.timestamp().isBefore(before));
		assertFalse(event.timestamp().isAfter(after));
		assertEquals("user-42", event.actorId().orElseThrow());
		assertEquals("/api/reports", event.target().orElseThrow());
		assertEquals("tenant-1", event.tenantId().orElseThrow());
		assertEquals("reporting", event.applicationId().orElseThrow());
		assertEquals("203.0.113.10", event.sourceIp().orElseThrow());
		assertTrue(event.correlationId().isPresent());
		assertFalse(event.metadata().containsKey("secret"));
		Map<?, ?> details = (Map<?, ?>) event.metadata().get("details");
		List<?> fields = (List<?>) details.get("fields");
		assertEquals(List.of("safe-entry"), fields);
		assertThrows(UnsupportedOperationException.class, () -> event.metadata().put("x", "y"));
		assertThrows(UnsupportedOperationException.class, () -> ((List<Object>) fields).add("x"));
		assertFalse(event.toString().contains("safe-entry"));
		assertFalse(event.toString().contains("203.0.113.10"));
	}

	@Test
	void auditEventSupportsExplicitValuesAndRejectsUnsafeInput() {
		Instant fixed = Instant.parse("2026-12-18T10:00:00Z");
		AuditEvent event = AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
				.eventId("event-123")
				.timestamp(fixed)
				.build();

		assertEquals("event-123", event.eventId());
		assertEquals(fixed, event.timestamp());
		assertTrue(event.actorId().isEmpty());
		assertTrue(event.metadata().isEmpty());

		assertThrows(IllegalArgumentException.class,
				() -> AuditEvent.builder(AuditCategory.AUTHENTICATION, " ", AuditOutcome.SUCCESS).build());
		assertThrows(IllegalArgumentException.class,
				() -> AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
						.eventId("bad id").build());
		assertThrows(IllegalArgumentException.class,
				() -> AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
						.metadata(" ", "value").build());
		assertThrows(NullPointerException.class,
				() -> AuditEvent.builder(null, "LOGIN", AuditOutcome.SUCCESS).build());
	}

	@Test
	void auditSinkReceivesImmutableEventOrPropagatesFailure() {
		AtomicReference<AuditEvent> captured = new AtomicReference<>();
		AuditSink sink = captured::set;
		AuditEvent event = AuditEvent.of(AuditCategory.SESSION, "LOGOUT", AuditOutcome.SUCCESS);

		sink.write(event);
		assertEquals(event, captured.get());

		AuditSink failingSink = ignored -> {
			throw new IllegalStateException("database unavailable");
		};
		assertThrows(IllegalStateException.class, () -> failingSink.write(event));
	}

	@Test
	void auditPublisherPropagatesEventsAndValidatesRequiredEvents() {
		AtomicReference<AuditEvent> captured = new AtomicReference<>();
		AuditPublisher publisher = captured::set;
		AuditEvent event = AuditEvent.of(AuditCategory.ADMINISTRATIVE, "IDENTITY_USER_CREATE",
				AuditOutcome.SUCCESS);

		publisher.publish(event);
		assertEquals(event, captured.get());
		assertThrows(NullPointerException.class, () -> publisher.publishRequired(null));

		AuditPublisher failingPublisher = ignored -> {
			throw new IllegalStateException("audit unavailable");
		};
		assertThrows(IllegalStateException.class, () -> failingPublisher.publish(event));
	}

	@Test
	void policyModelsAreImmutableAndScopesAreValidated() {
		Map<String, Object> rules = new LinkedHashMap<>();
		rules.put("requiredRole", "REPORT_APPROVER");
		Map<String, Object> conditions = new LinkedHashMap<>();
		conditions.put("tenant", "tenant-1");
		rules.put("conditions", conditions);

		PolicyDefinition definition = new PolicyDefinition("policy-1", "Report approval",
				PolicyScope.tenantApplication("tenant-1", "reporting"), 100, PolicyEffect.ALLOW, rules);
		rules.put("extra", "value");
		conditions.put("extra", "value");

		assertEquals("REPORT_APPROVER", definition.specification().get("requiredRole"));
		assertFalse(((Map<?, ?>) definition.specification().get("conditions")).containsKey("extra"));
		assertThrows(UnsupportedOperationException.class, () -> definition.specification().put("x", "y"));
		assertFalse(definition.toString().contains("REPORT_APPROVER"));

		Instant createdAt = Instant.parse("2026-12-18T10:00:00Z");
		PolicyVersion version = new PolicyVersion(definition, 1, true, createdAt);
		assertEquals("policy-1", version.policyId());
		assertEquals(1, version.version());
		assertTrue(version.active());
		assertEquals(createdAt, version.createdAt());
		assertThrows(IllegalArgumentException.class, () -> new PolicyVersion(definition, 0, true, createdAt));
		assertThrows(NullPointerException.class, () -> new PolicyVersion(null, 1, true, createdAt));
		assertThrows(NullPointerException.class, () -> new PolicyVersion(definition, 1, true, null));

		assertEquals(PolicyScope.global(), new PolicyScope(Optional.empty(), Optional.empty()));
		assertEquals(Optional.of("tenant-1"), PolicyScope.tenant("tenant-1").tenantId());
		assertEquals(Optional.of("reporting"), PolicyScope.application("reporting").applicationId());
		assertThrows(IllegalArgumentException.class, () -> PolicyScope.tenant(" "));
		assertThrows(NullPointerException.class, () -> PolicyScope.tenant(null));
	}

	@Test
	void tenantResolutionRequestNormalizesHeadersAndProtectsUntrustedInput() {
		List<String> headerValues = new ArrayList<>(List.of("tenant-one"));
		Map<String, List<String>> headers = new LinkedHashMap<>();
		headers.put("X-Tenant-ID", headerValues);
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("path", "/api/reports");

		TenantResolutionRequest request = TenantResolutionRequest.builder()
				.authentication(AuthenticationContext.of("user-42"))
				.host("tenant-one.example.test")
				.headers(headers)
				.attributes(attributes)
				.build();

		headerValues.add("tenant-two");
		attributes.put("other", "value");

		assertEquals(List.of("tenant-one"), request.headerValues("x-tenant-id"));
		assertEquals(List.of("tenant-one"), request.headerValues("X-TENANT-ID"));
		assertEquals(List.of("x-tenant-id"), new ArrayList<>(request.headers().keySet()));
		assertThrows(UnsupportedOperationException.class,
				() -> request.headers().put("x-extra", List.of("value")));
		assertThrows(UnsupportedOperationException.class,
				() -> ((List<String>) request.headers().get("x-tenant-id")).add("tenant-two"));
		assertFalse(request.attributes().containsKey("other"));
		assertTrue(request.authentication().isPresent());
		assertEquals("tenant-one.example.test", request.host().orElseThrow());
		assertFalse(request.toString().contains("tenant-one.example.test"));
		assertFalse(request.toString().contains("user-42"));

		assertThrows(IllegalArgumentException.class,
				() -> TenantResolutionRequest.builder().header("X-Bad", "line\nbreak").build());
		assertThrows(IllegalArgumentException.class,
				() -> TenantResolutionRequest.builder().header("X-Duplicate", "a").header("x-duplicate", "b").build());
		assertThrows(IllegalArgumentException.class,
				() -> TenantResolutionRequest.builder().host(" ").build());
		assertTrue(TenantResolutionRequest.builder().build().authentication().isEmpty());
		assertTrue(TenantResolutionRequest.builder().build().host().isEmpty());
	}

	@Test
	void extensionPointLambdasAndEnumsAreUsable() {
		AuthenticationContext principal = AuthenticationContext.of("user-42");
		AuthorizationRequest request = AuthorizationRequest.of(principal, Resource.of("report", "42"),
				Action.of("READ"));

		AttributeProvider provider = candidate -> Map.of("department", "finance");
		TenantResolver resolver = candidate -> Optional.of(TenantContext.of("tenant-1"));
		PolicyEngine engine = candidate -> AuthorizationDecision.abstain("NO_APPLICABLE_POLICY");

		assertEquals("finance", provider.provideAttributes(request).get("department"));
		assertEquals(TenantContext.of("tenant-1"), resolver.resolve(TenantResolutionRequest.builder()
				.authentication(principal).build()).orElseThrow());
		assertEquals(DecisionOutcome.ABSTAIN, engine.evaluate(request).outcome());
		assertEquals(3, TenantIsolationMode.values().length);
	}
}
