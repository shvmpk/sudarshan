package com.shvmpk.sudarshan.authorization.rbac;

import java.util.List;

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

class RoleAuthorizationGuardTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Action READ = Action.of("READ");

	@Test
	void authorizesAndChecksMethodRolesThroughCentralCoordinator() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.addHierarchy(Role.configured("ADMIN"), Role.configured("VIEWER"));
		registry.mapPermission(Role.configured("VIEWER"), Permission.of("REPORT_READ"));
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(new RbacAuthorizationContributor(registry)));
		RoleAuthorizationGuard guard = new RoleAuthorizationGuard(coordinator);
		AuthenticationContext principal = AuthenticationContext.builder("alice").role("ADMIN").build();

		AuthorizationDecision allowed = guard.authorize(principal, REPORT, READ,
				List.of(RoleRequirement.configured("ADMIN")));
		assertTrue(allowed.isAllowed());

		assertTrue(guard.authorize(principal, REPORT, READ, List.of(RoleRequirement.configured("VIEWER"))).isAllowed());
		guard.check(principal, REPORT, READ, List.of(RoleRequirement.configured("ADMIN")));

		AuthorizationDecision missingRole = guard.authorize(principal, REPORT, READ,
				List.of(RoleRequirement.configured("AUDITOR")));
		assertTrue(missingRole.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIRED_MISSING), missingRole.reasonCodes());
		AccessDeniedException denied = assertThrows(AccessDeniedException.class,
				() -> guard.check(principal, REPORT, READ, List.of(RoleRequirement.configured("AUDITOR"))));
		assertEquals("Access denied", denied.getMessage());
	}

	@Test
	void supportsExplicitTrustedGrantsAndTenantScopedRoleChecks() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TernarySetup setup = tenantSetup(registry, tenantA);
		RoleAuthorizationGuard guard = new RoleAuthorizationGuard(
				new DefaultAuthorizationCoordinator(List.of(new RbacAuthorizationContributor(registry))));
		AuthenticationContext principal = AuthenticationContext.builder("service-1").build();

		assertTrue(guard
			.authorize(principal, REPORT, READ, List.of(RoleGrant.client("customer-api", "AUDITOR")),
					List.of(RoleRequirement.client("customer-api", "AUDITOR")))
			.isAllowed());
		assertTrue(guard
			.authorize(principal, REPORT, READ, List.of(RoleGrant.realm("AUDITOR")),
					List.of(RoleRequirement.client("customer-api", "AUDITOR")))
			.isDenied());
		guard.check(principal, REPORT, READ, List.of(RoleGrant.client("customer-api", "AUDITOR")),
				List.of(RoleRequirement.client("customer-api", "AUDITOR")));

		assertTrue(guard
			.authorize(principal, REPORT, READ, tenantA,
					List.of(RoleGrant.client("customer-api", "AUDITOR").atTenant(tenantA)),
					List.of(RoleRequirement.client("customer-api", "AUDITOR").atTenant(tenantA)))
			.isAllowed());

		assertTrue(guard
			.authorize(principal, REPORT, READ, TenantContext.of("tenant-b"),
					List.of(RoleGrant.client("customer-api", "AUDITOR").atTenant(tenantA)),
					List.of(RoleRequirement.client("customer-api", "AUDITOR").atTenant(tenantA)))
			.isDenied());

		// The tenant overload also accepts global grants and applies hierarchy/mappings
		// for that tenant.
		RoleGrant globalAdmin = RoleGrant.client("customer-api", "MANAGER");
		assertTrue(guard
			.authorize(principal, REPORT, READ, tenantA, List.of(globalAdmin),
					List.of(RoleRequirement.client("customer-api", "AUDITOR")))
			.isAllowed());

		AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal, REPORT, READ).tenant(tenantA);
		RbacAuthorizationAttributes.roleGrants(request, List.of(globalAdmin));
		AuthorizationDecision requestDecision = guard.authorize(request.build(),
				List.of(RoleRequirement.client("customer-api", "AUDITOR")));
		assertTrue(requestDecision.isAllowed());
		guard.check(request.build(), List.of(RoleRequirement.client("customer-api", "AUDITOR")));
		assertTrue(setup.registry().revision() > 0);
	}

	@Test
	void failsClosedOnCoordinatorFailureAndRejectsInvalidRoleInputs() {
		AuthenticationContext principal = AuthenticationContext.of("alice");
		RoleAuthorizationGuard nullCoordinator = new RoleAuthorizationGuard(candidate -> null);
		AuthorizationDecision nullDecision = nullCoordinator.authorize(principal, REPORT, READ,
				List.of(RoleRequirement.configured("ADMIN")));
		assertTrue(nullDecision.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_GUARD_FAILED), nullDecision.reasonCodes());

		RoleAuthorizationGuard failingCoordinator = new RoleAuthorizationGuard(candidate -> {
			throw new IllegalStateException("sensitive-coordinator-detail");
		});
		assertEquals(List.of(RbacReasonCodes.ROLE_GUARD_FAILED),
				failingCoordinator.authorize(principal, REPORT, READ, List.of(RoleRequirement.configured("ADMIN")))
					.reasonCodes());
		assertThrows(AccessDeniedException.class,
				() -> failingCoordinator.check(principal, REPORT, READ, List.of(RoleRequirement.configured("ADMIN"))));

		AuthorizationCoordinator ignoring = candidate -> AuthorizationDecision.allow("ALLOWED_BY_OTHER");
		RoleAuthorizationGuard guard = new RoleAuthorizationGuard(ignoring);
		assertThrows(IllegalArgumentException.class, () -> guard.authorize(principal, REPORT, READ, List.of()));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, REPORT, READ, null));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, java.util.Arrays.asList((RoleRequirement) null)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(null, REPORT, READ, List.of(RoleRequirement.configured("ADMIN"))));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, null, READ, List.of(RoleRequirement.configured("ADMIN"))));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, null, List.of(RoleRequirement.configured("ADMIN"))));
		assertThrows(IllegalArgumentException.class,
				() -> guard.authorize(AuthorizationRequest.builder(principal, REPORT, READ).build(), List.of()));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(AuthorizationRequest.builder(principal, REPORT, READ).build(), null));
		assertThrows(NullPointerException.class, () -> guard.check(null, List.of(RoleRequirement.configured("ADMIN"))));
		assertThrows(NullPointerException.class, () -> guard.check(principal, REPORT, READ, null));
		assertThrows(NullPointerException.class, () -> new RoleAuthorizationGuard(null));
	}

	private static TernarySetup tenantSetup(DefaultRoleMappingRegistry registry, TenantContext tenantA) {
		Role manager = Role.client("customer-api", "MANAGER");
		Role auditor = Role.client("customer-api", "AUDITOR");
		registry.addHierarchy(RoleHierarchyLink.of(manager, auditor, tenantA));
		registry.mapPermission(RolePermissionMapping.of(auditor, Permission.of("REPORT_READ"), tenantA));
		return new TernarySetup(registry);
	}

	private record TernarySetup(DefaultRoleMappingRegistry registry) {
	}

}
