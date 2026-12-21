package com.shvmpk.sudarshan.authorization.groups;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultGroupMappingRegistryTest {

	@Test
	void publishesImmutableSnapshotsAndIncrementsRevisionOnChanges() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		assertEquals(0, registry.revision());
		assertTrue(registry.snapshot().hierarchy().isEmpty());
		assertTrue(registry.snapshot().roleMappings().isEmpty());
		assertTrue(registry.snapshot().permissionMappings().isEmpty());

		Group child = Group.of("ACCOUNTS");
		Group parent = Group.of("FINANCE");
		GroupHierarchyLink link = GroupHierarchyLink.of(child, parent);
		registry.addHierarchy(link);
		assertEquals(1, registry.revision());
		GroupMappingSnapshot first = registry.snapshot();

		registry.addHierarchy(link);
		assertEquals(1, registry.revision());
		assertEquals(first, registry.snapshot());

		GroupRoleMapping roleMapping = GroupRoleMapping.of(parent, Role.realm("REPORT_VIEWER"));
		registry.mapRole(roleMapping);
		assertEquals(2, registry.revision());
		GroupMappingSnapshot second = registry.snapshot();
		assertTrue(first.hierarchy().contains(link));
		assertTrue(first.roleMappings().isEmpty());
		assertTrue(second.hierarchy().contains(link));
		assertTrue(second.roleMappings().contains(roleMapping));
		assertNotSame(first, second);

		registry.mapRole(GroupRoleMapping.of(parent, Role.realm("REPORT_VIEWER")));
		assertEquals(2, registry.revision());

		GroupPermissionMapping permissionMapping = GroupPermissionMapping.of(parent,
				Permission.of("REPORT_READ"));
		registry.mapPermission(permissionMapping);
		assertEquals(3, registry.revision());
		registry.mapPermission(permissionMapping);
		assertEquals(3, registry.revision());

		assertTrue(registry.unmapRole(roleMapping));
		assertEquals(4, registry.revision());
		assertFalse(registry.unmapRole(roleMapping));
		assertEquals(4, registry.revision());
		assertTrue(registry.unmapPermission(permissionMapping));
		assertEquals(5, registry.revision());
		assertFalse(registry.unmapPermission(permissionMapping));
		assertEquals(5, registry.revision());
		assertTrue(registry.removeHierarchy(link));
		assertEquals(6, registry.revision());
		assertFalse(registry.removeHierarchy(link));
		assertEquals(6, registry.revision());

		registry.replaceMappings(List.of(link), List.of(roleMapping), List.of(permissionMapping));
		assertEquals(7, registry.revision());
		assertTrue(registry.snapshot().hierarchy().contains(link));
		assertTrue(registry.snapshot().roleMappings().contains(roleMapping));
		assertTrue(registry.snapshot().permissionMappings().contains(permissionMapping));
		registry.clear();
		assertEquals(8, registry.revision());
		assertTrue(registry.snapshot().hierarchy().isEmpty());
		assertTrue(registry.snapshot().roleMappings().isEmpty());
		assertTrue(registry.snapshot().permissionMappings().isEmpty());

		assertThrows(UnsupportedOperationException.class, () -> registry.snapshot().hierarchy().add(link));
		assertThrows(UnsupportedOperationException.class,
				() -> registry.snapshot().roleMappings().add(roleMapping));
		assertThrows(UnsupportedOperationException.class,
				() -> registry.snapshot().permissionMappings().add(permissionMapping));
		assertThrows(NullPointerException.class, () -> registry.addHierarchy(null));
		assertThrows(NullPointerException.class, () -> registry.removeHierarchy(null));
		assertThrows(NullPointerException.class, () -> registry.mapRole(null));
		assertThrows(NullPointerException.class, () -> registry.unmapRole(null));
		assertThrows(NullPointerException.class, () -> registry.mapPermission(null));
		assertThrows(NullPointerException.class, () -> registry.unmapPermission(null));
		assertThrows(NullPointerException.class, () -> registry.replaceMappings(null, List.of(), List.of()));
		assertThrows(NullPointerException.class, () -> registry.replaceMappings(List.of(), null, List.of()));
		assertThrows(NullPointerException.class, () -> registry.replaceMappings(List.of(), List.of(), null));
	}

	@Test
	void expandsNestedHierarchyInheritanceAndCyclesSafely() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		Group accounts = Group.of("ACCOUNTS");
		Group finance = Group.of("FINANCE");
		Group staff = Group.of("STAFF");
		registry.addHierarchy(accounts, finance);
		registry.addHierarchy(finance, staff);
		registry.addHierarchy(staff, accounts);
		registry.addHierarchy(accounts, accounts);
		assertEquals(4, registry.revision());

		Set<Group> effective = registry.snapshot()
			.effectiveGroups(List.of(GroupMembership.of(accounts)), Optional.empty());

		assertEquals(Set.of(accounts, finance, staff), effective);
		assertTrue(registry.snapshot()
			.satisfiesGroups(effective, List.of(GroupRequirement.group("STAFF")), Optional.empty()));
		assertFalse(registry.snapshot()
			.satisfiesGroups(effective, List.of(GroupRequirement.group("MISSING")), Optional.empty()));
	}

	@Test
	void derivesParentMembershipForNestedSlashDelimitedGroupPaths() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		registry.mapPermission(Group.of("/finance"), Permission.of("FINANCE_READ"));
		registry.mapPermission(Group.of("/finance/accounts/payable"), Permission.of("PAYABLE_APPROVE"));

		Set<Group> effective = registry.snapshot()
			.effectiveGroups(List.of(GroupMembership.of("/finance/accounts/payable")), Optional.empty());

		assertEquals(Set.of(Group.of("/finance/accounts/payable"), Group.of("/finance/accounts"),
				Group.of("/finance")), effective);
		assertEquals(Set.of(Permission.of("FINANCE_READ"), Permission.of("PAYABLE_APPROVE")),
				registry.snapshot().permissionsFor(effective, Optional.empty()));
		assertTrue(registry.snapshot()
			.satisfiesGroups(effective, List.of(GroupRequirement.group("/finance")), Optional.empty()));

		Set<Group> explicit = registry.snapshot()
			.effectiveGroups(List.of(GroupMembership.of("FINANCE")), Optional.empty());
		assertEquals(Set.of(Group.of("FINANCE")), explicit);
	}

	@Test
	void appliesTenantScopedMembershipsHierarchyRoleAndPermissionMappings() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Group child = Group.of("ACCOUNTS");
		Group parent = Group.of("FINANCE");
		Role viewer = Role.realm("VIEWER");
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		registry.addHierarchy(GroupHierarchyLink.of(child, parent, tenantA));
		registry.mapRole(GroupRoleMapping.of(parent, viewer, tenantA));
		registry.mapRole(GroupRoleMapping.of(child, Role.realm("AUDITOR")));
		registry.mapPermission(GroupPermissionMapping.of(parent, export, tenantA));
		registry.mapPermission(GroupPermissionMapping.of(child, read));

		GroupMappingSnapshot snapshot = registry.snapshot();
		GroupMembership scopedMembership = GroupMembership.of(child).atTenant(tenantA);

		Set<Group> effectiveA = snapshot.effectiveGroups(List.of(scopedMembership), Optional.of(tenantA));
		Set<Group> effectiveB = snapshot.effectiveGroups(List.of(scopedMembership), Optional.of(tenantB));
		Set<Group> effectiveNone = snapshot.effectiveGroups(List.of(scopedMembership), Optional.empty());

		assertEquals(Set.of(child, parent), effectiveA);
		assertTrue(effectiveB.isEmpty());
		assertTrue(effectiveNone.isEmpty());
		assertEquals(Set.of(viewer, Role.realm("AUDITOR")), snapshot.rolesFor(effectiveA, Optional.of(tenantA)));
		assertEquals(Set.of(Role.realm("AUDITOR")), snapshot.rolesFor(effectiveA, Optional.empty()));
		assertEquals(Set.of(Role.realm("AUDITOR")), snapshot.rolesFor(effectiveA, Optional.of(tenantB)));
		assertEquals(Set.of(export, read), snapshot.permissionsFor(effectiveA, Optional.of(tenantA)));
		assertEquals(Set.of(read), snapshot.permissionsFor(effectiveA, Optional.empty()));
		assertEquals(Set.of(read), snapshot.permissionsFor(effectiveA, Optional.of(tenantB)));
		assertTrue(snapshot.satisfiesGroups(effectiveA, List.of(GroupRequirement.group("FINANCE")),
				Optional.of(tenantA)));
		assertFalse(snapshot.satisfiesGroups(effectiveA,
				List.of(GroupRequirement.group("FINANCE").atTenant(tenantB)), Optional.of(tenantA)));
		assertTrue(snapshot.satisfiesGroups(Set.of(child),
				List.of(GroupRequirement.group("ACCOUNTS").atTenant(tenantA)), Optional.of(tenantA)));
		assertFalse(snapshot.satisfiesGroups(Set.of(child),
				List.of(GroupRequirement.group("ACCOUNTS").atTenant(tenantA)), Optional.empty()));
	}

	@Test
	void invalidatesDerivedCachesSafelyWhenMappingsOrMembershipsChange() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		Group child = Group.of("ACCOUNTS");
		Group parent = Group.of("FINANCE");
		Role viewer = Role.configured("VIEWER");
		Permission read = Permission.of("REPORT_READ");
		List<GroupMembership> childMembership = List.of(GroupMembership.of(child));

		GroupMappingSnapshot before = registry.snapshot();
		assertEquals(Set.of(child), before.effectiveGroups(childMembership, Optional.empty()));
		assertTrue(before.rolesFor(Set.of(child), Optional.empty()).isEmpty());
		assertTrue(before.permissionsFor(Set.of(child), Optional.empty()).isEmpty());

		registry.addHierarchy(child, parent);
		GroupMappingSnapshot afterHierarchy = registry.snapshot();
		assertEquals(1, afterHierarchy.revision());
		assertEquals(Set.of(child), before.effectiveGroups(childMembership, Optional.empty()));
		assertEquals(Set.of(child, parent), afterHierarchy.effectiveGroups(childMembership, Optional.empty()));

		registry.mapRole(parent, viewer);
		GroupMappingSnapshot afterRole = registry.snapshot();
		assertEquals(2, afterRole.revision());
		assertTrue(afterHierarchy.rolesFor(Set.of(child, parent), Optional.empty()).isEmpty());
		assertEquals(Set.of(viewer), afterRole.rolesFor(Set.of(child, parent), Optional.empty()));

		registry.mapPermission(parent, read);
		GroupMappingSnapshot afterPermission = registry.snapshot();
		assertEquals(3, afterPermission.revision());
		assertTrue(afterHierarchy.permissionsFor(Set.of(child, parent), Optional.empty()).isEmpty());
		assertEquals(Set.of(read), afterPermission.permissionsFor(Set.of(child, parent), Optional.empty()));

		List<GroupMembership> parentMembership = List.of(GroupMembership.of(parent));
		assertEquals(Set.of(viewer), afterPermission.rolesFor(Set.of(parent), Optional.empty()));
		assertEquals(Set.of(parent), afterPermission.effectiveGroups(parentMembership, Optional.empty()));
		assertEquals(Set.of(read), afterPermission.permissionsFor(Set.of(parent), Optional.empty()));
		assertTrue(before.effectiveGroups(parentMembership, Optional.empty()).equals(Set.of(parent)));
	}

	@Test
	void validatesSnapshotInputsAndGroupRequirements() {
		Group finance = Group.of("FINANCE");
		GroupMappingSnapshot snapshot = new GroupMappingSnapshot(1, List.of(),
				List.of(GroupRoleMapping.of(finance, Role.realm("VIEWER"))),
				List.of(GroupPermissionMapping.of(finance, Permission.of("REPORT_READ"))));

		assertEquals(Set.of(finance), snapshot.effectiveGroups(List.of(GroupMembership.of(finance)),
				Optional.empty()));
		assertTrue(snapshot.effectiveGroups(List.of(), Optional.empty()).isEmpty());
		assertThrows(NullPointerException.class, () -> snapshot.effectiveGroups(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.effectiveGroups(List.of(), null));
		assertThrows(NullPointerException.class, () -> snapshot.rolesFor(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.rolesFor(List.of(), null));
		assertThrows(NullPointerException.class, () -> snapshot.permissionsFor(null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.permissionsFor(List.of(), null));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesGroups(null, List.of(), Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesGroups(List.of(), null, Optional.empty()));
		assertThrows(NullPointerException.class, () -> snapshot.satisfiesGroups(List.of(), List.of(), null));
		assertThrows(IllegalArgumentException.class,
				() -> new GroupMappingSnapshot(-1, List.of(), List.of(), List.of()));
		assertThrows(NullPointerException.class,
				() -> new GroupMappingSnapshot(1, null, List.of(), List.of()));
		assertThrows(NullPointerException.class,
				() -> new GroupMappingSnapshot(1, List.of(), null, List.of()));
		assertThrows(NullPointerException.class,
				() -> new GroupMappingSnapshot(1, List.of(), List.of(), null));
		assertTrue(snapshot.satisfiesGroups(Set.of(finance), List.of(GroupRequirement.group("FINANCE")),
				Optional.empty()));
		assertFalse(snapshot.satisfiesGroups(Set.of(finance), List.of(GroupRequirement.group("OTHER")),
				Optional.empty()));
	}
}
