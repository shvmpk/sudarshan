package com.shvmpk.sudarshan.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

@SuppressWarnings("unchecked")
class ModelImmutabilityTest {

	@Test
	void authenticationContextDefensivelyCopiesCollectionsAndAttributes() {
		Set<String> roles = new LinkedHashSet<>(List.of("REPORT_VIEWER"));
		Set<String> groups = new LinkedHashSet<>(List.of("FINANCE"));
		List<String> claimRoles = new ArrayList<>(List.of("reader"));
		Map<String, Object> nested = new LinkedHashMap<>();
		nested.put("departments", new ArrayList<>(List.of("finance")));
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("claimRoles", claimRoles);
		attributes.put("nested", nested);

		AuthenticationContext context = AuthenticationContext.builder("user-42")
				.issuer("https://issuer.example")
				.clientId("sample-client")
				.roles(roles)
				.groups(groups)
				.attributes(attributes)
				.build();

		roles.add("ADMIN");
		groups.add("ADMIN");
		claimRoles.add("writer");
		nested.put("extra", "value");
		attributes.put("extra", "value");

		assertEquals(Set.of("REPORT_VIEWER"), context.roles());
		assertEquals(Set.of("FINANCE"), context.groups());
		assertEquals(List.of("reader"), context.attributes().get("claimRoles"));
		assertFalse(((Map<?, ?>) context.attributes().get("nested")).containsKey("extra"));
		assertFalse(context.attributes().containsKey("extra"));
		assertThrows(UnsupportedOperationException.class, () -> context.roles().add("ADMIN"));
		assertThrows(UnsupportedOperationException.class, () -> context.groups().add("ADMIN"));
		assertThrows(UnsupportedOperationException.class, () -> context.attributes().put("extra", "value"));

		Map<?, ?> nestedCopy = (Map<?, ?>) context.attributes().get("nested");
		List<?> departments = (List<?>) nestedCopy.get("departments");
		assertThrows(UnsupportedOperationException.class, () -> ((List<Object>) departments).add("other"));
		assertEquals(List.of("reader"), context.attributes().get("claimRoles"));
	}

	@Test
	void authenticationContextUsesSafeToStringAndRejectsInvalidValues() {
		AuthenticationContext context = AuthenticationContext.builder("user-42")
				.attribute("secret", "super-secret-value")
				.build();

		assertFalse(context.toString().contains("user-42"));
		assertFalse(context.toString().contains("super-secret-value"));
		assertThrows(IllegalArgumentException.class, () -> AuthenticationContext.builder(" ").build());
		assertThrows(IllegalArgumentException.class,
				() -> AuthenticationContext.builder("user").role(" ").build());
		assertThrows(NullPointerException.class,
				() -> AuthenticationContext.builder("user").attribute("key", null));
	}

	@Test
	void authorizationRequestDefensivelyCopiesPermissionsAndAttributes() {
		List<Permission> permissions = new ArrayList<>(List.of(Permission.of("REPORT_READ")));
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("environment", new LinkedHashMap<>(Map.of("region", "eu")));
		TenantContext tenant = TenantContext.of("tenant-1");
		CorrelationId correlationId = CorrelationId.generate();

		AuthorizationRequest request = AuthorizationRequest.builder(
						AuthenticationContext.of("user-42"), Resource.of("report", "42"), Action.of("READ"))
				.tenant(tenant)
				.applicationId("reporting")
				.correlationId(correlationId)
				.requiredPermissions(permissions)
				.attributes(attributes)
				.build();

		permissions.add(Permission.of("REPORT_EXPORT"));
		attributes.put("extra", "value");
		((Map<String, Object>) attributes.get("environment")).put("zone", "b");

		assertEquals(Set.of(Permission.of("REPORT_READ")), request.requiredPermissions());
		assertFalse(request.attributes().containsKey("extra"));
		assertFalse(((Map<?, ?>) request.attributes().get("environment")).containsKey("zone"));
		assertThrows(UnsupportedOperationException.class,
				() -> request.requiredPermissions().add(Permission.of("REPORT_EXPORT")));
		assertThrows(UnsupportedOperationException.class, () -> request.attributes().put("extra", "value"));
		assertEquals(tenant, request.tenant().orElseThrow());
		assertEquals("reporting", request.applicationId().orElseThrow());
		assertEquals(correlationId, request.correlationId().orElseThrow());
		assertFalse(request.toString().contains("value"));
	}

	@Test
	void valueObjectsRejectBlankOrUnsafeIdentifiers() {
		assertThrows(IllegalArgumentException.class, () -> Permission.of(" "));
		assertThrows(IllegalArgumentException.class, () -> Action.of(" "));
		assertThrows(IllegalArgumentException.class, () -> Resource.of(" "));
		assertThrows(IllegalArgumentException.class, () -> Resource.of("report", " "));
		assertThrows(NullPointerException.class, () -> Resource.of("report", null));
		assertThrows(NullPointerException.class, () -> new Resource("report", null));
		assertThrows(IllegalArgumentException.class, () -> new TenantContext(" "));
		assertThrows(IllegalArgumentException.class, () -> new CorrelationId("has spaces"));
		assertThrows(IllegalArgumentException.class, () -> new CorrelationId("line\nbreak"));

		CorrelationId generated = CorrelationId.generate();
		assertFalse(generated.value().isBlank());
		assertEquals(generated.value(), generated.toString());
		assertEquals("correlationId", CorrelationId.MDC_KEY);

		assertEquals(Permission.of("REPORT_READ"), Permission.of("REPORT_READ"));
		assertNotEquals(Permission.of("REPORT_READ"), Permission.of("REPORT_WRITE"));
		assertEquals(Resource.of("report", "42"), Resource.of("report", "42"));
		assertEquals(java.util.Optional.empty(), Resource.of("report").id());
		assertEquals("READ", Action.of("READ").name());
	}

	@Test
	void authorizationRequestDefaultsToNoOptionalScopeOrRequirements() {
		AuthorizationRequest request = AuthorizationRequest.of(
				AuthenticationContext.of("user-42"), Resource.of("report"), Action.of("READ"));

		assertTrue(request.tenant().isEmpty());
		assertTrue(request.applicationId().isEmpty());
		assertTrue(request.correlationId().isEmpty());
		assertTrue(request.requiredPermissions().isEmpty());
		assertTrue(request.attributes().isEmpty());
		assertThrows(IllegalArgumentException.class,
				() -> AuthorizationRequest.builder(AuthenticationContext.of("user-42"), Resource.of("report"),
						Action.of("READ")).applicationId(" ").build());
	}
}
