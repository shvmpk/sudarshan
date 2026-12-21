package com.shvmpk.sudarshan.authorization.permissions;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultPermissionRegistryTest {

	private static final Permission READ = Permission.of("REPORT_READ");

	private static final Permission APPROVE = Permission.of("INVOICE_APPROVE");

	private static final Resource REPORT = Resource.of("report");

	private static final Resource INVOICE = Resource.of("invoice");

	private static final Action READ_ACTION = Action.of("READ");

	private static final Action APPROVE_ACTION = Action.of("APPROVE");

	@Test
	void publishesImmutableVersionedSnapshotsAndSupportsMappingOverrides() {
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		assertEquals(0, registry.revision());
		assertTrue(registry.snapshot().definitions().isEmpty());
		assertTrue(registry.snapshot().resolve(REPORT, READ_ACTION, Optional.empty(), Optional.empty())
			.isEmpty());
		assertFalse(registry.snapshot().isKnown(READ, Optional.empty(), Optional.empty()));

		PermissionDefinition readDefinition = PermissionDefinition.of(READ, REPORT, READ_ACTION);
		registry.define(readDefinition);
		assertEquals(1, registry.revision());
		PermissionSnapshot first = registry.snapshot();
		assertTrue(first.definitions().contains(readDefinition));
		assertTrue(first.isKnown(READ, Optional.empty(), Optional.empty()));
		assertTrue(first.isApplicable(READ, REPORT, READ_ACTION, Optional.empty(), Optional.empty()));
		assertFalse(first.isApplicable(READ, REPORT, APPROVE_ACTION, Optional.empty(), Optional.empty()));
		assertEquals(Set.of(READ), first.resolve(REPORT, READ_ACTION, Optional.empty(), Optional.empty()));
		assertEquals(Set.of(), first.resolve(Resource.of("report", "annual-2026"), APPROVE_ACTION,
				Optional.empty(), Optional.empty()));

		registry.define(PermissionDefinition.of(READ, REPORT, READ_ACTION));
		assertEquals(1, registry.revision());
		assertEquals(first, registry.snapshot());

		PermissionDefinition overridden = PermissionDefinition.of(READ, INVOICE, READ_ACTION);
		registry.define(overridden);
		assertEquals(2, registry.revision());
		PermissionSnapshot second = registry.snapshot();
		assertNotSame(first, second);
		assertEquals(Set.of(READ), first.resolve(REPORT, READ_ACTION, Optional.empty(), Optional.empty()));
		assertEquals(Set.of(), second.resolve(REPORT, READ_ACTION, Optional.empty(), Optional.empty()));
		assertEquals(Set.of(READ), second.resolve(INVOICE, READ_ACTION, Optional.empty(), Optional.empty()));

		assertFalse(registry.remove(readDefinition),
				"removing an overridden definition by old value must not remove the replacement");
		assertEquals(2, registry.revision());
		assertTrue(registry.snapshot().definitions().contains(overridden));
		assertTrue(registry.remove(overridden));
		assertEquals(3, registry.revision());
		assertFalse(registry.remove(overridden));
		assertEquals(3, registry.revision());
		assertTrue(registry.snapshot().definitions().isEmpty());

		registry.replaceDefinitions(List.of(readDefinition));
		assertEquals(4, registry.revision());
		assertTrue(registry.snapshot().definitions().contains(readDefinition));
		registry.clear();
		assertEquals(5, registry.revision());
		assertTrue(registry.snapshot().definitions().isEmpty());

		assertThrows(UnsupportedOperationException.class,
				() -> registry.snapshot().definitions().add(readDefinition));
		assertThrows(NullPointerException.class, () -> registry.define(null));
		assertThrows(NullPointerException.class, () -> registry.remove(null));
		assertThrows(NullPointerException.class, () -> registry.replaceDefinitions(null));
		assertThrows(NullPointerException.class,
				() -> registry.replaceDefinitions(java.util.Arrays.asList((PermissionDefinition) null)));
		assertThrows(IllegalArgumentException.class, () -> new PermissionSnapshot(-1, List.of()));
		assertThrows(IllegalArgumentException.class, () -> registry.replaceDefinitions(
				List.of(PermissionDefinition.of(READ, REPORT, READ_ACTION),
						PermissionDefinition.of(READ, INVOICE, READ_ACTION))));
	}

	@Test
	void appliesTenantAndApplicationScopePrecedenceAndOverrides() {
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		PermissionDefinition global = PermissionDefinition.of(READ, REPORT, READ_ACTION);
		PermissionDefinition tenant = PermissionDefinition.of(READ, REPORT, APPROVE_ACTION).atTenant(tenantA);
		PermissionDefinition application = PermissionDefinition.of(READ, INVOICE, READ_ACTION)
			.forApplication("billing-app");
		PermissionDefinition tenantAndApplication = PermissionDefinition.of(READ, INVOICE, APPROVE_ACTION)
			.atTenant(tenantA)
			.forApplication("billing-app");
		registry.replaceDefinitions(List.of(global, tenant, application, tenantAndApplication));

		PermissionSnapshot snapshot = registry.snapshot();
		assertTrue(snapshot.isApplicable(READ, REPORT, READ_ACTION, Optional.empty(), Optional.empty()));
		assertTrue(snapshot.isKnown(READ, Optional.empty(), Optional.empty()));

		assertTrue(snapshot.isApplicable(READ, REPORT, APPROVE_ACTION, Optional.of(tenantA), Optional.empty()));
		assertFalse(snapshot.isApplicable(READ, REPORT, READ_ACTION, Optional.of(tenantA), Optional.empty()),
				"tenant definition overrides global definition for the same permission");

		assertTrue(snapshot.isApplicable(READ, INVOICE, READ_ACTION, Optional.empty(),
				Optional.of("billing-app")));
		assertFalse(snapshot.isApplicable(READ, REPORT, READ_ACTION, Optional.empty(),
				Optional.of("billing-app")),
				"application definition overrides global definition");

		assertTrue(snapshot.isApplicable(READ, INVOICE, APPROVE_ACTION, Optional.of(tenantA),
				Optional.of("billing-app")));
		assertFalse(snapshot.isApplicable(READ, REPORT, APPROVE_ACTION, Optional.of(tenantA),
				Optional.of("billing-app")),
				"tenant-and-application definition overrides less specific scopes");

		assertTrue(snapshot.isApplicable(READ, INVOICE, READ_ACTION, Optional.of(tenantB),
				Optional.of("billing-app")));
		assertTrue(snapshot.isApplicable(READ, REPORT, READ_ACTION, Optional.of(tenantB), Optional.empty()));
		assertFalse(snapshot.isApplicable(READ, REPORT, APPROVE_ACTION, Optional.of(tenantB), Optional.empty()));
		assertFalse(snapshot.isApplicable(READ, INVOICE, READ_ACTION, Optional.of(tenantA), Optional.empty()));

		assertEquals(Set.of(READ), snapshot.resolve(REPORT, APPROVE_ACTION, Optional.of(tenantA), Optional.empty()));
		assertEquals(Set.of(), snapshot.resolve(REPORT, READ_ACTION, Optional.of(tenantA), Optional.empty()));

		registry.remove(tenantAndApplication);
		assertTrue(snapshot.isApplicable(READ, INVOICE, APPROVE_ACTION, Optional.of(tenantA),
				Optional.of("billing-app")),
				"old snapshot remains internally consistent");
		assertFalse(registry.snapshot().isApplicable(READ, INVOICE, APPROVE_ACTION, Optional.of(tenantA),
				Optional.of("billing-app")));
		assertTrue(registry.snapshot().isApplicable(READ, INVOICE, READ_ACTION, Optional.of(tenantA),
				Optional.of("billing-app")),
				"removing the most specific definition activates the next most specific scope");
	}

	@Test
	void validatesPermissionDefinitionsAndMatchingScopes() {
		TenantContext tenant = TenantContext.of("tenant-a");
		PermissionDefinition definition = PermissionDefinition.of(READ, REPORT, READ_ACTION);
		assertEquals(PermissionDefinition.of(READ, "report", "READ"), definition);
		assertEquals(PermissionDefinition.of(READ, REPORT, READ_ACTION).hashCode(), definition.hashCode());
		assertFalse(definition.tenant().isPresent());
		assertFalse(definition.applicationId().isPresent());
		assertEquals(0, definition.scopeRank());
		assertTrue(definition.matches(REPORT, READ_ACTION));
		assertTrue(definition.matches(Resource.of("report", "annual-2026"), READ_ACTION));
		assertFalse(definition.matches(INVOICE, READ_ACTION));
		assertFalse(definition.matches(REPORT, APPROVE_ACTION));

		Resource identified = Resource.of("report", "annual-2026");
		PermissionDefinition identifiedDefinition = PermissionDefinition.of(READ, identified, READ_ACTION);
		assertTrue(identifiedDefinition.matches(identified, READ_ACTION));
		assertFalse(identifiedDefinition.matches(REPORT, READ_ACTION));

		PermissionDefinition scoped = definition.atTenant(tenant).forApplication("billing-app");
		assertNotEquals(definition, scoped);
		assertEquals(Optional.of(tenant), scoped.tenant());
		assertEquals(Optional.of("billing-app"), scoped.applicationId());
		assertEquals(3, scoped.scopeRank());
		assertTrue(scoped.isActiveFor(Optional.of(tenant), Optional.of("billing-app")));
		assertFalse(scoped.isActiveFor(Optional.empty(), Optional.of("billing-app")));
		assertFalse(scoped.isActiveFor(Optional.of(tenant), Optional.empty()));
		assertFalse(scoped.isActiveFor(Optional.of(TenantContext.of("tenant-b")),
				Optional.of("billing-app")));
		assertEquals(1, definition.atTenant(tenant).scopeRank());
		assertEquals(2, definition.forApplication("billing-app").scopeRank());
		assertTrue(scoped.toString().contains("billing-app"));

		assertThrows(NullPointerException.class, () -> PermissionDefinition.of(null, REPORT, READ_ACTION));
		assertThrows(NullPointerException.class, () -> PermissionDefinition.of(READ, null, READ_ACTION));
		assertThrows(NullPointerException.class, () -> PermissionDefinition.of(READ, REPORT, null));
		assertThrows(NullPointerException.class, () -> PermissionDefinition.of(READ, (String) null, "READ"));
		assertThrows(NullPointerException.class, () -> PermissionDefinition.of(READ, "report", (String) null));
		assertThrows(IllegalArgumentException.class,
				() -> PermissionDefinition.of(READ, REPORT, READ_ACTION).forApplication(" "));
		assertThrows(NullPointerException.class, () -> definition.atTenant(null));
		assertThrows(NullPointerException.class, () -> definition.forApplication(null));
		assertThrows(NullPointerException.class, () -> definition.matches(null, READ_ACTION));
		assertThrows(NullPointerException.class, () -> definition.matches(REPORT, null));
		assertThrows(NullPointerException.class, () -> definition.isActiveFor(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> definition.isActiveFor(Optional.empty(), null));

		PermissionSnapshot snapshot = new PermissionSnapshot(1, List.of(definition));
		assertThrows(NullPointerException.class,
				() -> snapshot.effectiveDefinitions(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.isKnown(null, Optional.empty(), Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.resolve(null, READ_ACTION, Optional.empty(),
				Optional.empty()));
		assertThrows(NullPointerException.class, () -> new PermissionSnapshot(1, null));
		assertThrows(NullPointerException.class, () -> new PermissionSnapshot(1,
				java.util.Arrays.asList((PermissionDefinition) null)));
		assertEquals(PermissionSnapshot.empty(0), PermissionSnapshot.empty(0));
	}

}
