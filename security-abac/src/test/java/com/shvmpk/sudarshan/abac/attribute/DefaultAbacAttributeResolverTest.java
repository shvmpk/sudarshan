package com.shvmpk.sudarshan.abac.attribute;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.abac.AbacEnvironment;
import com.shvmpk.sudarshan.abac.AbacReasonCodes;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies built-in and dynamic attribute resolution, trusted value sources,
 * tenant scoping, time/ownership/custom providers, and fail-closed behavior.
 */
class DefaultAbacAttributeResolverTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	private static final CorrelationId CORRELATION_ID = new CorrelationId("corr-123");

	@Test
	void resolvesBuiltInAndDynamicallyMappedAttributesFromTrustedContext() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		registry.register(AbacAttributeDefinition.mapping("user.authorizedDepartments",
				AbacAttributeCategory.USER, AbacValueType.STRING_SET, "authorizedDepartments"));
		registry.map("employee.department", AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
				"employee.department");
		registry.map("environment.region", AbacAttributeCategory.ENVIRONMENT, AbacValueType.STRING,
				"region");
		registry.map("request.priority", AbacAttributeCategory.REQUEST, AbacValueType.NUMBER, "priority");
		registry.map("custom.risk", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "risk");

		AtomicReference<AuthorizationRequest> providerRequest = new AtomicReference<>();
		AttributeProvider provider = request -> {
			providerRequest.set(request);
			return Map.of("risk", 8);
		};
		AtomicReference<AuthorizationRequest> ownershipRequest = new AtomicReference<>();
		DefaultAbacAttributeResolver resolver = new DefaultAbacAttributeResolver(registry, List.of(provider),
				request -> {
					ownershipRequest.set(request);
					return true;
				}, CLOCK, AbacEnvironment.of(Map.of("region", "eu")));
		AuthorizationRequest request = request();

		AbacResolvedAttributes resolved = resolver.resolve(request);

		assertEquals(request, providerRequest.get());
		assertEquals(request, ownershipRequest.get());
		assertEquals("alice", resolved.find(AbacBuiltInAttributes.USER_SUBJECT).orElseThrow());
		assertEquals("https://issuer.example.test",
				resolved.find(AbacBuiltInAttributes.USER_ISSUER).orElseThrow());
		assertEquals("hr-client", resolved.find(AbacBuiltInAttributes.USER_CLIENT_ID).orElseThrow());
		assertEquals(Set.of("MANAGER", "AUDITOR"), resolved.find(AbacBuiltInAttributes.USER_ROLES).orElseThrow());
		assertEquals(Set.of("FINANCE", "EMPLOYEES"),
				resolved.find(AbacBuiltInAttributes.USER_GROUPS).orElseThrow());
		assertEquals("sales", resolved.find(AbacBuiltInAttributes.USER_DEPARTMENT).orElseThrow());
		assertEquals("manager", resolved.find(AbacBuiltInAttributes.USER_DESIGNATION).orElseThrow());
		assertEquals("acme", resolved.find(AbacBuiltInAttributes.USER_ORGANIZATION).orElseThrow());
		assertEquals(Set.of("sales", "support"),
				resolved.find("user.authorizedDepartments").orElseThrow());
		assertEquals("tenant-a", resolved.find(AbacBuiltInAttributes.TENANT_ID).orElseThrow());
		assertEquals(Set.of("FINANCE", "EMPLOYEES"),
				resolved.find(AbacBuiltInAttributes.GROUP_MEMBERSHIPS).orElseThrow());
		assertEquals("employee-record", resolved.find(AbacBuiltInAttributes.RESOURCE_TYPE).orElseThrow());
		assertEquals("emp-7", resolved.find(AbacBuiltInAttributes.RESOURCE_ID).orElseThrow());
		assertEquals(true, resolved.find(AbacBuiltInAttributes.OWNERSHIP_OWNED).orElseThrow());
		assertEquals("READ", resolved.find(AbacBuiltInAttributes.REQUEST_ACTION).orElseThrow());
		assertEquals("hr-app", resolved.find(AbacBuiltInAttributes.REQUEST_APPLICATION_ID).orElseThrow());
		assertEquals("corr-123",
				resolved.find(AbacBuiltInAttributes.REQUEST_CORRELATION_ID).orElseThrow());
		assertEquals(2, resolved.find("request.priority").orElseThrow());
		assertEquals("eu", resolved.find("environment.region").orElseThrow());
		assertEquals(8, resolved.find("custom.risk").orElseThrow());
		assertEquals("sales", resolved.find("employee.department").orElseThrow());
		assertEquals(NOW, resolved.find(AbacBuiltInAttributes.TIME_NOW).orElseThrow());
	}

	@Test
	void missingSourcesRemovedMappingsAndReplacementsStayCurrent() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		registry.map("missing.principal", AbacAttributeCategory.USER, AbacValueType.STRING, "absent");
		registry.map("missing.tenant", AbacAttributeCategory.TENANT, AbacValueType.STRING, "absent");
		registry.map("missing.environment", AbacAttributeCategory.ENVIRONMENT, AbacValueType.STRING,
				"absent");
		registry.map("missing.custom", AbacAttributeCategory.CUSTOM, AbacValueType.STRING, "absent");
		registry.map("missing.time", AbacAttributeCategory.TIME, AbacValueType.STRING, "unknown");
		DefaultAbacAttributeResolver resolver = new DefaultAbacAttributeResolver(registry, List.of(), null,
				CLOCK, AbacEnvironment.empty());

		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.attributes(Map.of("department", "sales"))
			.build();
		AuthorizationRequest withoutTenant = AuthorizationRequest
			.builder(principal, Resource.of("employee-record"), Action.of("READ"))
			.build();
		AbacResolvedAttributes withoutTenantOrOwnership = resolver.resolve(withoutTenant);
		assertFalse(withoutTenantOrOwnership.contains("missing.principal"));
		assertFalse(withoutTenantOrOwnership.contains("missing.tenant"));
		assertFalse(withoutTenantOrOwnership.contains("missing.environment"));
		assertFalse(withoutTenantOrOwnership.contains("missing.custom"));
		assertFalse(withoutTenantOrOwnership.contains("missing.time"));
		assertFalse(withoutTenantOrOwnership.contains(AbacBuiltInAttributes.OWNERSHIP_OWNED));
		assertFalse(withoutTenantOrOwnership.contains(AbacBuiltInAttributes.TENANT_ID));

		registry.map("mapped.value", AbacAttributeCategory.USER, AbacValueType.STRING, "department");
		assertEquals("sales", resolver.resolve(request()).find("mapped.value").orElseThrow());
		registry.map("mapped.value", AbacAttributeCategory.USER, AbacValueType.STRING, "organization");
		assertEquals("acme", resolver.resolve(request()).find("mapped.value").orElseThrow());
		assertTrue(registry.remove("mapped.value"));
		assertFalse(resolver.resolve(request()).contains("mapped.value"));
	}

	@Test
	void rejectsAttributeValuesThatDoNotMatchDeclaredTypes() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.attribute("department", List.of("sales"))
			.attribute("badSet", List.of("FINANCE", 7))
			.build();
		AuthorizationRequest request = AuthorizationRequest
			.of(principal, Resource.of("report"), Action.of("READ"));
		DefaultAbacAttributeResolver resolver = new DefaultAbacAttributeResolver(registry);

		AbacAttributeResolutionException stringFailure = assertThrows(
				AbacAttributeResolutionException.class, () -> resolver.resolve(request));
		assertEquals(AbacReasonCodes.ATTRIBUTE_INVALID, stringFailure.reasonCode());
		assertEquals(AbacReasonCodes.ATTRIBUTE_INVALID, stringFailure.getMessage());
		assertFalse(stringFailure.getMessage().contains("sales"));

		registry.register(AbacAttributeDefinition.mapping("user.badSet", AbacAttributeCategory.USER,
				AbacValueType.STRING_SET, "badSet"));
		AbacAttributeResolutionException setFailure = assertThrows(AbacAttributeResolutionException.class,
				() -> resolver.resolve(request));
		assertEquals(AbacReasonCodes.ATTRIBUTE_INVALID, setFailure.reasonCode());

		DefaultAbacAttributeRegistry customRegistry = new DefaultAbacAttributeRegistry();
		customRegistry.map("custom.nan", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "nan");
		DefaultAbacAttributeResolver customResolver = new DefaultAbacAttributeResolver(customRegistry,
				List.of(candidate -> Map.of("nan", Double.NaN)), null, CLOCK, AbacEnvironment.empty());
		AbacAttributeResolutionException nanFailure = assertThrows(AbacAttributeResolutionException.class,
				() -> customResolver.resolve(request()));
		assertEquals(AbacReasonCodes.ATTRIBUTE_INVALID, nanFailure.reasonCode());
	}

	@Test
	void customProviderFailuresFailClosedWithSanitizedReasonAndOrderedPrecedence() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		registry.map("custom.risk", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "risk");
		AuthorizationRequest request = request();

		DefaultAbacAttributeResolver ordered = new DefaultAbacAttributeResolver(registry,
				List.of(candidate -> Map.of("risk", 8), candidate -> Map.of("risk", 3)), null, CLOCK,
				AbacEnvironment.empty());
		assertEquals(8, ordered.resolve(request).find("custom.risk").orElseThrow());

		DefaultAbacAttributeResolver throwing = new DefaultAbacAttributeResolver(registry,
				List.of(candidate -> {
					throw new IllegalStateException("provider-secret-detail");
				}), null, CLOCK, AbacEnvironment.empty());
		AbacAttributeResolutionException thrown = assertThrows(AbacAttributeResolutionException.class,
				() -> throwing.resolve(request));
		assertEquals(AbacReasonCodes.PROVIDER_FAILED, thrown.reasonCode());
		assertEquals(AbacReasonCodes.PROVIDER_FAILED, thrown.getMessage());
		assertFalse(thrown.getMessage().contains("provider-secret-detail"));

		DefaultAbacAttributeResolver nullMap = new DefaultAbacAttributeResolver(registry,
				List.of(candidate -> null), null, CLOCK, AbacEnvironment.empty());
		assertEquals(AbacReasonCodes.PROVIDER_FAILED,
				assertThrows(AbacAttributeResolutionException.class, () -> nullMap.resolve(request))
					.reasonCode());

		Map<String, Object> nullValue = new HashMap<>();
		nullValue.put("risk", null);
		DefaultAbacAttributeResolver nullValueResolver = new DefaultAbacAttributeResolver(registry,
				List.of(candidate -> nullValue), null, CLOCK, AbacEnvironment.empty());
		assertEquals(AbacReasonCodes.PROVIDER_FAILED,
				assertThrows(AbacAttributeResolutionException.class,
						() -> nullValueResolver.resolve(request)).reasonCode());

		DefaultAbacAttributeResolver blankKey = new DefaultAbacAttributeResolver(registry,
				List.of(candidate -> Map.of(" ", 8)), null, CLOCK, AbacEnvironment.empty());
		assertEquals(AbacReasonCodes.PROVIDER_FAILED,
				assertThrows(AbacAttributeResolutionException.class, () -> blankKey.resolve(request))
					.reasonCode());
	}

	@Test
	void ownershipAttributeIsMissingWithoutResolverAndFailsClosedOnResolverError() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		AuthorizationRequest request = request();

		assertFalse(new DefaultAbacAttributeResolver(registry).resolve(request)
			.contains(AbacBuiltInAttributes.OWNERSHIP_OWNED));
		assertEquals(false, new DefaultAbacAttributeResolver(registry, List.of(), candidate -> false, CLOCK,
				AbacEnvironment.empty()).resolve(request).find(AbacBuiltInAttributes.OWNERSHIP_OWNED)
			.orElseThrow());

		DefaultAbacAttributeResolver failing = new DefaultAbacAttributeResolver(registry, List.of(),
				candidate -> {
					throw new IllegalArgumentException("ownership-secret-detail");
				}, CLOCK, AbacEnvironment.empty());
		AbacAttributeResolutionException failure = assertThrows(AbacAttributeResolutionException.class,
				() -> failing.resolve(request));
		assertEquals(AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED, failure.reasonCode());
		assertEquals(AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED, failure.getMessage());
		assertFalse(failure.getMessage().contains("ownership-secret-detail"));
	}

	@Test
	void customAndTenantAttributesAreScopedToResolvedTenantAndNeverTakenFromRequestInput() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		registry.map("custom.tenantData", AbacAttributeCategory.CUSTOM, AbacValueType.STRING, "tenantData");
		AttributeProvider tenantProvider = candidate -> candidate.tenant()
			.map(tenant -> Map.<String, Object>of("tenantData", tenant.tenantId() + "-data"))
			.orElse(Map.of());
		DefaultAbacAttributeResolver resolver = new DefaultAbacAttributeResolver(registry,
				List.of(tenantProvider), null, CLOCK, AbacEnvironment.empty());

		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.attribute("department", "sales")
			.build();
		AuthorizationRequest tenantA = AuthorizationRequest.builder(principal,
				Resource.of("employee-record"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.attribute("tenantData", "client-supplied-value")
			.build();
		AuthorizationRequest tenantB = AuthorizationRequest.builder(principal,
				Resource.of("employee-record"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-b"))
			.build();
		AuthorizationRequest noTenant = AuthorizationRequest.builder(principal,
				Resource.of("employee-record"), Action.of("READ"))
			.attribute("tenantData", "client-supplied-value")
			.build();

		AbacResolvedAttributes resolvedA = resolver.resolve(tenantA);
		assertEquals("tenant-a", resolvedA.find(AbacBuiltInAttributes.TENANT_ID).orElseThrow());
		assertEquals("tenant-a-data", resolvedA.find("custom.tenantData").orElseThrow());
		assertEquals("tenant-b-data",
				resolver.resolve(tenantB).find("custom.tenantData").orElseThrow());
		assertFalse(resolver.resolve(noTenant).contains("custom.tenantData"));

		DefaultAbacAttributeResolver withoutProvider = new DefaultAbacAttributeResolver(registry);
		assertFalse(withoutProvider.resolve(tenantA).contains("custom.tenantData"));
	}

	private static AuthorizationRequest request() {
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.issuer("https://issuer.example.test")
			.clientId("hr-client")
			.roles(List.of("MANAGER", "AUDITOR"))
			.groups(List.of("FINANCE", "EMPLOYEES"))
			.attributes(Map.of("department", "sales", "designation", "manager", "organization", "acme",
					"authorizedDepartments", List.of("sales", "support")))
			.build();
		return AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("hr-app")
			.correlationId(CORRELATION_ID)
			.attribute("employee.department", "sales")
			.attribute("employee.organization", "acme")
			.attribute("priority", 2)
			.attribute("region", "eu")
			.build();
	}

}
