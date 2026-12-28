package com.shvmpk.sudarshan.authorization.groups;

import java.util.List;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupGrantSourcesTest {

	private static final Resource REPORT = Resource.of("report");

	private static final Action READ = Action.of("READ");

	@Test
	void resolvesRolesAndPermissionsFromEffectiveGroupsAndTenantMappings() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Group accounts = Group.of("ACCOUNTS");
		Group finance = Group.of("FINANCE");
		Role viewer = Role.configured("FINANCE_VIEWER");
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		registry.addHierarchy(accounts, finance);
		registry.mapRole(finance, viewer);
		registry.mapPermission(GroupPermissionMapping.of(finance, read, tenantA));
		registry.mapPermission(finance, export);
		GroupRoleGrantSource roleSource = new GroupRoleGrantSource(registry);
		GroupPermissionGrantSource permissionSource = new GroupPermissionGrantSource(registry);

		AuthenticationContext principal = AuthenticationContext.builder("alice").group("ACCOUNTS").build();
		AuthorizationRequest noTenant = AuthorizationRequest.builder(principal, REPORT, READ).build();
		assertEquals(List.of(RoleGrant.of(viewer)), List.copyOf(roleSource.resolve(noTenant)));
		assertEquals(Set.of(export), Set.copyOf(permissionSource.resolve(noTenant)));

		AuthorizationRequest tenantARequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantA)
			.build();
		assertEquals(Set.of(read, export), Set.copyOf(permissionSource.resolve(tenantARequest)));

		AuthorizationRequest tenantBRequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB)
			.build();
		assertEquals(Set.of(export), Set.copyOf(permissionSource.resolve(tenantBRequest)));

		// Additional trusted sources combine with principal groups.
		GroupMembershipSource additional = request -> List.of(GroupMembership.of("AUDITOR"));
		registry.mapRole(Group.of("AUDITOR"), Role.configured("AUDITOR"));
		GroupRoleGrantSource combinedRoleSource = new GroupRoleGrantSource(registry, List.of(additional));
		assertEquals(Set.of(RoleGrant.of(viewer), RoleGrant.of(Role.configured("AUDITOR"))),
				Set.copyOf(combinedRoleSource.resolve(noTenant)));

		// Mapping changes are reflected by the next resolution.
		registry.unmapRole(GroupRoleMapping.of(finance, viewer));
		registry.unmapPermission(GroupPermissionMapping.of(finance, export));
		assertTrue(roleSource.resolve(noTenant).isEmpty());
		assertTrue(permissionSource.resolve(noTenant).isEmpty());
	}

	@Test
	void failsClosedWhenMembershipSourcesFailAndValidatesInputs() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		AuthenticationContext principal = AuthenticationContext.of("alice");
		AuthorizationRequest request = AuthorizationRequest.builder(principal, REPORT, READ).build();
		GroupMembershipSource throwing = candidate -> {
			throw new IllegalStateException("sensitive-source-detail");
		};
		GroupRoleGrantSource failingRoleSource = new GroupRoleGrantSource(registry, List.of(throwing));
		GroupPermissionGrantSource failingPermissionSource = new GroupPermissionGrantSource(registry,
				List.of(throwing));
		assertThrows(GroupSourceFailure.class, () -> failingRoleSource.resolve(request));
		assertThrows(GroupSourceFailure.class, () -> failingPermissionSource.resolve(request));

		GroupMembershipSource nullResult = candidate -> null;
		assertThrows(GroupSourceFailure.class,
				() -> new GroupRoleGrantSource(registry, List.of(nullResult)).resolve(request));
		GroupMembershipSource nullElement = candidate -> java.util.Arrays.asList((GroupMembership) null);
		assertThrows(GroupSourceFailure.class,
				() -> new GroupPermissionGrantSource(registry, List.of(nullElement)).resolve(request));

		assertThrows(NullPointerException.class, () -> new GroupRoleGrantSource(null));
		assertThrows(NullPointerException.class, () -> new GroupPermissionGrantSource(null));
		assertThrows(NullPointerException.class,
				() -> new GroupRoleGrantSource(registry, List.of((GroupMembershipSource) null)));
		assertThrows(NullPointerException.class,
				() -> new GroupPermissionGrantSource(registry, List.of((GroupMembershipSource) null)));
		assertThrows(NullPointerException.class, () -> new GroupRoleGrantSource(registry, null));
		assertThrows(NullPointerException.class, () -> new GroupPermissionGrantSource(registry, null));
		assertThrows(NullPointerException.class, () -> new GroupRoleGrantSource(registry).resolve(null));
		assertThrows(NullPointerException.class, () -> new GroupPermissionGrantSource(registry).resolve(null));
	}

}
