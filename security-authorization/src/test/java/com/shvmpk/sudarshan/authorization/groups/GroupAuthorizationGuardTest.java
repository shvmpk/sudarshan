package com.shvmpk.sudarshan.authorization.groups;

import java.util.List;

import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupAuthorizationGuardTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Action READ = Action.of("READ");

	@Test
	void authorizesAndChecksMethodGroupsThroughCentralCoordinator() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		Group accounts = Group.of("ACCOUNTS");
		Group finance = Group.of("FINANCE");
		registry.addHierarchy(accounts, finance);
		GroupAuthorizationGuard guard = new GroupAuthorizationGuard(
				new DefaultAuthorizationCoordinator(List.of(new GroupAuthorizationContributor(registry))));
		AuthenticationContext principal = AuthenticationContext.builder("alice").group("ACCOUNTS").build();

		AuthorizationDecision inherited = guard.authorize(principal, REPORT, READ,
				List.of(GroupRequirement.group("FINANCE")));
		assertTrue(inherited.isAllowed());
		guard.check(principal, REPORT, READ, List.of(GroupRequirement.group("FINANCE")));

		AuthenticationContext nested = AuthenticationContext.builder("bob").group("/finance/accounts").build();
		assertTrue(guard.authorize(nested, REPORT, READ, List.of(GroupRequirement.group("/finance"))).isAllowed());

		AuthorizationDecision missing = guard.authorize(principal, REPORT, READ,
				List.of(GroupRequirement.group("AUDITORS")));
		assertTrue(missing.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIRED_MISSING), missing.reasonCodes());
		AccessDeniedException denied = assertThrows(AccessDeniedException.class,
				() -> guard.check(principal, REPORT, READ, List.of(GroupRequirement.group("AUDITORS"))));
		assertEquals("Access denied", denied.getMessage());
	}

	@Test
	void supportsExplicitTrustedMembershipsAndTenantScopedGroupChecks() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Group finance = Group.of("FINANCE");
		Role tenantViewer = Role.configured("TENANT_VIEWER");
		Permission tenantRead = Permission.of("TENANT_REPORT_READ");
		registry.mapRole(GroupRoleMapping.of(finance, tenantViewer, tenantA));
		registry.mapPermission(GroupPermissionMapping.of(finance, tenantRead, tenantA));
		GroupAuthorizationGuard guard = new GroupAuthorizationGuard(
				new DefaultAuthorizationCoordinator(List.of(new GroupAuthorizationContributor(registry))));
		AuthenticationContext principal = AuthenticationContext.of("service-1");

		// Explicit trusted memberships work without principal groups and stay
		// tenant-scoped.
		assertTrue(guard
			.authorize(principal, REPORT, READ, List.of(GroupMembership.of(finance)),
					List.of(GroupRequirement.group("FINANCE")))
			.isAllowed());
		assertTrue(guard
			.authorize(principal, REPORT, READ, List.of(GroupMembership.of(finance).atTenant(tenantA)),
					List.of(GroupRequirement.group("FINANCE")))
			.isDenied());

		guard.check(principal, REPORT, READ, tenantA, List.of(GroupMembership.of(finance).atTenant(tenantA)),
				List.of(GroupRequirement.group("FINANCE").atTenant(tenantA)));
		assertThrows(AccessDeniedException.class,
				() -> guard.check(principal, REPORT, READ, tenantB,
						List.of(GroupMembership.of(finance).atTenant(tenantA)),
						List.of(GroupRequirement.group("FINANCE").atTenant(tenantA))));

		// Group-to-role and group-to-permission mappings stay tenant-scoped in request
		// checks.
		AuthorizationRequest.Builder tenantARequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantA);
		RbacAuthorizationAttributes.requiredRoles(tenantARequest,
				List.of(RoleRequirement.configured("TENANT_VIEWER").atTenant(tenantA)));
		tenantARequest.requiredPermission(tenantRead);
		GroupAuthorizationAttributes.memberships(tenantARequest, List.of(GroupMembership.of(finance)));
		AuthorizationRequest authorizedRequest = tenantARequest.build();
		assertTrue(guard.authorize(authorizedRequest, List.of(GroupRequirement.group("FINANCE"))).isAllowed());
		guard.check(authorizedRequest, List.of(GroupRequirement.group("FINANCE")));

		AuthorizationRequest.Builder tenantBRequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB)
			.requiredPermission(tenantRead);
		GroupAuthorizationAttributes.memberships(tenantBRequest, List.of(GroupMembership.of(finance)));
		assertTrue(guard.authorize(tenantBRequest.build(), List.of(GroupRequirement.group("FINANCE"))).isDenied());
	}

	@Test
	void failsClosedOnCoordinatorFailureAndRejectsInvalidInputs() {
		AuthenticationContext principal = AuthenticationContext.of("alice");
		GroupAuthorizationGuard nullCoordinator = new GroupAuthorizationGuard(candidate -> null);
		AuthorizationDecision nullDecision = nullCoordinator.authorize(principal, REPORT, READ,
				List.of(GroupRequirement.group("FINANCE")));
		assertTrue(nullDecision.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_GUARD_FAILED), nullDecision.reasonCodes());

		GroupAuthorizationGuard failingCoordinator = new GroupAuthorizationGuard(candidate -> {
			throw new IllegalStateException("sensitive-coordinator-detail");
		});
		assertEquals(List.of(GroupReasonCodes.GROUP_GUARD_FAILED),
				failingCoordinator.authorize(principal, REPORT, READ, List.of(GroupRequirement.group("FINANCE")))
					.reasonCodes());
		assertThrows(AccessDeniedException.class,
				() -> failingCoordinator.check(principal, REPORT, READ, List.of(GroupRequirement.group("FINANCE"))));

		AuthorizationCoordinator ignoring = candidate -> AuthorizationDecision.allow("ALLOWED_BY_OTHER");
		GroupAuthorizationGuard guard = new GroupAuthorizationGuard(ignoring);
		assertTrue(guard.authorize(principal, REPORT, READ, List.of(GroupRequirement.group("FINANCE"))).isAllowed());
		assertThrows(IllegalArgumentException.class, () -> guard.authorize(principal, REPORT, READ, List.of()));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, REPORT, READ, null));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, java.util.Arrays.asList((GroupRequirement) null)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(null, REPORT, READ, List.of(GroupRequirement.group("FINANCE"))));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, null, READ, List.of(GroupRequirement.group("FINANCE"))));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, null, List.of(GroupRequirement.group("FINANCE"))));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, REPORT, READ, null, List.of(),
				List.of(GroupRequirement.group("FINANCE"))));
		assertThrows(IllegalArgumentException.class,
				() -> guard.authorize(AuthorizationRequest.builder(principal, REPORT, READ).build(), List.of()));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(AuthorizationRequest.builder(principal, REPORT, READ).build(), null));
		assertThrows(NullPointerException.class, () -> guard.check(null, List.of(GroupRequirement.group("FINANCE"))));
		assertThrows(NullPointerException.class, () -> guard.check(principal, REPORT, READ, null));
		assertThrows(NullPointerException.class, () -> new GroupAuthorizationGuard(null));
	}

}
