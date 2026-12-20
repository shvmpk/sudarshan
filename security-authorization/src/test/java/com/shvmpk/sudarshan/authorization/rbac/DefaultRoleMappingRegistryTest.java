package com.shvmpk.sudarshan.authorization.rbac;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultRoleMappingRegistryTest {

	@Test
	void publishesImmutableSnapshotsAndIncrementsRevisionOnChanges() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		assertEquals(0, registry.revision());
		assertTrue(registry.snapshot().hierarchy().isEmpty());
		assertTrue(registry.snapshot().permissionMappings().isEmpty());

		Role admin = Role.realm("ADMIN");
		Role viewer = Role.realm("VIEWER");
		RoleHierarchyLink link = RoleHierarchyLink.of(admin, viewer);
		registry.addHierarchy(link);
		assertEquals(1, registry.revision());
		RoleMappingSnapshot first = registry.snapshot();

		registry.addHierarchy(link);
		assertEquals(1, registry.revision());
		assertEquals(first, registry.snapshot());

		RolePermissionMapping mapping = RolePermissionMapping.of(viewer, Permission.of("REPORT_READ"));
		registry.mapPermission(mapping);
		assertEquals(2, registry.revision());
		RoleMappingSnapshot second = registry.snapshot();
		assertTrue(first.hierarchy().contains(link));
		assertTrue(first.permissionMappings().isEmpty());
		assertTrue(second.hierarchy().contains(link));
		assertTrue(second.permissionMappings().contains(mapping));
		assertNotSame(first, second);

		registry.mapPermission(RolePermissionMapping.of(viewer, Permission.of("REPORT_READ")));
		assertEquals(2, registry.revision());
		assertTrue(registry.unmapPermission(mapping));
		assertEquals(3, registry.revision());
		assertFalse(registry.unmapPermission(mapping));
		assertEquals(3, registry.revision());
		assertTrue(registry.removeHierarchy(link));
		assertEquals(4, registry.revision());
		assertFalse(registry.removeHierarchy(link));
		assertEquals(4, registry.revision());

		registry.replaceMappings(List.of(link), List.of(mapping));
		assertEquals(5, registry.revision());
		assertTrue(registry.snapshot().hierarchy().contains(link));
		assertTrue(registry.snapshot().permissionMappings().contains(mapping));
		registry.clear();
		assertEquals(6, registry.revision());
		assertTrue(registry.snapshot().hierarchy().isEmpty());
		assertTrue(registry.snapshot().permissionMappings().isEmpty());

		assertThrows(UnsupportedOperationException.class, () -> registry.snapshot().hierarchy().add(link));
		assertThrows(UnsupportedOperationException.class,
				() -> registry.snapshot().permissionMappings().add(mapping));
		assertThrows(NullPointerException.class, () -> registry.addHierarchy(null));
		assertThrows(NullPointerException.class, () -> registry.removeHierarchy(null));
		assertThrows(NullPointerException.class, () -> registry.mapPermission(null));
		assertThrows(NullPointerException.class, () -> registry.unmapPermission(null));
		assertThrows(NullPointerException.class, () -> registry.replaceMappings(null, List.of()));
		assertThrows(NullPointerException.class, () -> registry.replaceMappings(List.of(), null));
	}

	@Test
	void expandsTransitiveHierarchyAndHandlesCyclesSafely() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		Role admin = Role.realm("ADMIN");
		Role manager = Role.realm("MANAGER");
		Role viewer = Role.realm("VIEWER");
		Role auditor = Role.configured("AUDITOR");
		registry.addHierarchy(admin, manager);
		registry.addHierarchy(manager, viewer);
		registry.addHierarchy(viewer, admin);
		registry.addHierarchy(admin, auditor);
		registry.addHierarchy(admin, admin);
		// 5 links total: admin->manager, manager->viewer, viewer->admin, admin->auditor, admin->admin
		assertEquals(5, registry.revision());

		RoleMappingSnapshot snapshot = registry.snapshot();
		Set<Role> effective = snapshot.effectiveRoles(List.of(RoleGrant.realm("ADMIN")), Optional.empty());

		assertEquals(Set.of(admin, manager, viewer, auditor), effective);
		assertTrue(snapshot.effectiveRoles(List.of(RoleGrant.realm("VIEWER")), Optional.empty())
			.contains(admin));
		assertTrue(snapshot.effectiveRoles(List.of(RoleGrant.configured("AUDITOR")), Optional.empty())
			.equals(Set.of(auditor)));
	}

	@Test
	void appliesTenantScopedGrantsHierarchyLinksAndMappings() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Role admin = Role.realm("ADMIN");
		Role viewer = Role.realm("VIEWER");
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		registry.addHierarchy(RoleHierarchyLink.of(admin, viewer, tenantA));
		registry.mapPermission(RolePermissionMapping.of(admin, export, tenantA));
		registry.mapPermission(RolePermissionMapping.of(viewer, read));

		RoleMappingSnapshot snapshot = registry.snapshot();
		RoleGrant tenantGrant = RoleGrant.realm("ADMIN").atTenant(tenantA);

		Set<Role> effectiveA = snapshot.effectiveRoles(List.of(tenantGrant), Optional.of(tenantA));
		Set<Role> effectiveB = snapshot.effectiveRoles(List.of(tenantGrant), Optional.of(tenantB));
		Set<Role> effectiveNone = snapshot.effectiveRoles(List.of(tenantGrant), Optional.empty());

		assertEquals(Set.of(admin, viewer), effectiveA);
		assertTrue(effectiveB.isEmpty());
		assertTrue(effectiveNone.isEmpty());
		assertEquals(Set.of(export, read), snapshot.permissionsFor(effectiveA, Optional.of(tenantA)));
		assertEquals(Set.of(read), snapshot.permissionsFor(effectiveA, Optional.empty()));
		assertEquals(Set.of(read), snapshot.permissionsFor(effectiveA, Optional.of(tenantB)));

		assertTrue(snapshot.satisfiesRoles(effectiveA, List.of(RoleRequirement.realm("VIEWER")), Optional.of(tenantA)));
		assertFalse(snapshot.satisfiesRoles(effectiveA,
				List.of(RoleRequirement.realm("VIEWER").atTenant(tenantB)), Optional.of(tenantA)));
		assertTrue(snapshot.satisfiesRoles(Set.of(admin),
				List.of(RoleRequirement.realm("ADMIN").atTenant(tenantA)), Optional.of(tenantA)));
		assertFalse(snapshot.satisfiesRoles(Set.of(admin),
				List.of(RoleRequirement.realm("ADMIN").atTenant(tenantA)), Optional.empty()));
	}

	@Test
	void invalidatesDerivedRoleCachesSafelyWhenMappingsChange() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		Role admin = Role.realm("ADMIN");
		Role viewer = Role.realm("VIEWER");
		Permission read = Permission.of("REPORT_READ");
		List<RoleGrant> grants = List.of(RoleGrant.realm("ADMIN"));

		RoleMappingSnapshot before = registry.snapshot();
		assertEquals(Set.of(admin), before.effectiveRoles(grants, Optional.empty()));
		assertTrue(before.permissionsFor(Set.of(admin), Optional.empty()).isEmpty());

		registry.addHierarchy(admin, viewer);
		RoleMappingSnapshot afterHierarchy = registry.snapshot();
		assertEquals(1, afterHierarchy.revision());
		assertEquals(Set.of(admin), before.effectiveRoles(grants, Optional.empty()));
		assertEquals(Set.of(admin, viewer), afterHierarchy.effectiveRoles(grants, Optional.empty()));

		registry.mapPermission(viewer, read);
		RoleMappingSnapshot afterMapping = registry.snapshot();
		assertEquals(2, afterMapping.revision());
		assertTrue(afterHierarchy.permissionsFor(Set.of(admin, viewer), Optional.empty()).isEmpty());
		assertEquals(Set.of(read), afterMapping.permissionsFor(Set.of(admin, viewer), Optional.empty()));

		registry.unmapPermission(RolePermissionMapping.of(viewer, read));
		RoleMappingSnapshot afterRemoval = registry.snapshot();
		assertEquals(3, afterRemoval.revision());
		assertEquals(Set.of(read), afterMapping.permissionsFor(Set.of(admin, viewer), Optional.empty()));
		assertTrue(afterRemoval.permissionsFor(Set.of(admin, viewer), Optional.empty()).isEmpty());
	}

	@Test
	void validatesSnapshotInputsAndMatchesRoleRequirements() {
		RoleMappingSnapshot snapshot = new RoleMappingSnapshot(1,
				List.of(RoleHierarchyLink.of(Role.realm("ADMIN"), Role.realm("VIEWER"))),
				List.of(RolePermissionMapping.of(Role.realm("VIEWER"), Permission.of("REPORT_READ"))));

		assertEquals(Set.of(Role.realm("ADMIN"), Role.realm("VIEWER")), snapshot
			.effectiveRoles(List.of(RoleGrant.realm("ADMIN")), Optional.empty()));
		assertTrue(snapshot.effectiveRoles(List.of(), Optional.empty()).isEmpty());
		assertThrows(NullPointerException.class, () -> snapshot.effectiveRoles(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.effectiveRoles(List.of(), null));
		assertThrows(NullPointerException.class, () -> snapshot.permissionsFor(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.permissionsFor(List.of(), null));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesRoles(null, List.of(), Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesRoles(Set.of(), null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesRoles(Set.of(), List.of(), null));
		assertThrows(IllegalArgumentException.class, () -> new RoleMappingSnapshot(-1, List.of(), List.of()));
		assertTrue(snapshot.satisfiesRoles(Set.of(Role.realm("ADMIN")),
				List.of(RoleRequirement.role("ADMIN")), Optional.empty()));
		assertFalse(snapshot.satisfiesRoles(Set.of(Role.realm("ADMIN")),
				List.of(RoleRequirement.client("customer-api", "ADMIN")), Optional.empty()));
	}
}
