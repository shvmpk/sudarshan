package com.shvmpk.sudarshan.authorization.rbac;

import java.util.List;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RbacAuthorizationContributorTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Action READ = Action.of("READ");

	private static final Permission REPORT_READ = Permission.of("REPORT_READ");

	@Test
	void evaluatesMultipleRolesHierarchyAndRoleMappings() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		Role admin = Role.realm("ADMIN");
		Role manager = Role.realm("MANAGER");
		Role viewer = Role.realm("VIEWER");
		Role auditor = Role.realm("AUDITOR");
		registry.addHierarchy(admin, manager);
		registry.addHierarchy(manager, viewer);
		registry.mapPermission(viewer, REPORT_READ);
		registry.mapPermission(manager, Permission.of("REPORT_EXPORT"));
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext alice = AuthenticationContext.builder("alice").build();

		AuthorizationRequest.Builder adminRequest = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(adminRequest, List.of(RoleGrant.realm("ADMIN")));
		RbacAuthorizationAttributes.requiredRoles(adminRequest,
				List.of(RoleRequirement.realm("ADMIN"), RoleRequirement.realm("VIEWER")));
		adminRequest.requiredPermission(REPORT_READ);
		AuthorizationDecision adminDecision = contributor.evaluate(adminRequest.build());

		assertTrue(adminDecision.isAllowed());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED,
				RbacReasonCodes.ROLE_PERMISSION_SATISFIED), adminDecision.reasonCodes());

		AuthorizationRequest.Builder multipleRoles = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(multipleRoles,
				List.of(RoleGrant.realm("VIEWER"), RoleGrant.realm("AUDITOR")));
		RbacAuthorizationAttributes.requiredRoles(multipleRoles,
				List.of(RoleRequirement.realm("VIEWER"), RoleRequirement.realm("AUDITOR")));
		assertTrue(contributor.evaluate(multipleRoles.build()).isAllowed());

		AuthorizationRequest.Builder missingSecondRole = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(missingSecondRole, List.of(RoleGrant.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredRoles(missingSecondRole,
				List.of(RoleRequirement.realm("VIEWER"), RoleRequirement.realm("AUDITOR")));
		AuthorizationDecision denied = contributor.evaluate(missingSecondRole.build());
		assertTrue(denied.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIRED_MISSING), denied.reasonCodes());
	}

	@Test
	void evaluatesAnyOfRolesAndFailsWhenNoneMatch() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.addHierarchy(Role.realm("ADMIN"), Role.realm("VIEWER"));
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext alice = AuthenticationContext.builder("alice").build();

		AuthorizationRequest.Builder satisfied = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(satisfied, List.of(RoleGrant.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredAnyRoles(satisfied,
				List.of(RoleRequirement.realm("ADMIN"), RoleRequirement.realm("VIEWER")));
		AuthorizationDecision anyAllowed = contributor.evaluate(satisfied.build());
		assertTrue(anyAllowed.isAllowed());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED), anyAllowed.reasonCodes());

		AuthorizationRequest.Builder noneSatisfied = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(noneSatisfied, List.of(RoleGrant.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredAnyRoles(noneSatisfied,
				List.of(RoleRequirement.realm("ADMIN"), RoleRequirement.realm("MANAGER")));
		AuthorizationDecision anyDenied = contributor.evaluate(noneSatisfied.build());
		assertTrue(anyDenied.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_ANY_REQUIRED_MISSING), anyDenied.reasonCodes());

		AuthorizationRequest.Builder combinedMissing = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(combinedMissing, List.of(RoleGrant.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredRoles(combinedMissing,
				List.of(RoleRequirement.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredAnyRoles(combinedMissing,
				List.of(RoleRequirement.realm("ADMIN"), RoleRequirement.realm("MANAGER")));
		AuthorizationDecision missingAny = contributor.evaluate(combinedMissing.build());
		assertTrue(missingAny.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_ANY_REQUIRED_MISSING), missingAny.reasonCodes());

		AuthorizationRequest.Builder combinedSatisfied = AuthorizationRequest.builder(alice, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(combinedSatisfied, List.of(RoleGrant.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredRoles(combinedSatisfied,
				List.of(RoleRequirement.realm("VIEWER")));
		RbacAuthorizationAttributes.requiredAnyRoles(combinedSatisfied,
				List.of(RoleRequirement.realm("ADMIN"), RoleRequirement.realm("VIEWER")));
		AuthorizationDecision combinedAllowed = contributor.evaluate(combinedSatisfied.build());
		assertTrue(combinedAllowed.isAllowed());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIREMENT_SATISFIED), combinedAllowed.reasonCodes());

		AuthorizationRequest malformed = AuthorizationRequest.builder(alice, REPORT, READ)
			.attribute(RbacAuthorizationAttributes.REQUIRED_ANY_ROLES, "not-a-list")
			.build();
		AuthorizationDecision malformedDecision = contributor.evaluate(malformed);
		assertTrue(malformedDecision.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_EVALUATION_FAILED), malformedDecision.reasonCodes());
	}

	@Test
	void distinguishesRealmClientAndConfiguredRoleProvenance() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.mapPermission(Role.client("customer-api", "ADMIN"), Permission.of("CLIENT_ADMIN_READ"));
		registry.mapPermission(Role.realm("ADMIN"), REPORT_READ);
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext principal = AuthenticationContext.builder("alice").build();

		AuthorizationRequest realmAdmin = withExplicitGrants(principal, List.of(RoleGrant.realm("ADMIN")),
				List.of(RoleRequirement.realm("ADMIN")));
		assertTrue(contributor.evaluate(realmAdmin).isAllowed());

		AuthorizationRequest realmAsClient = withExplicitGrants(principal, List.of(RoleGrant.realm("ADMIN")),
				List.of(RoleRequirement.client("customer-api", "ADMIN")));
		AuthorizationDecision deniedClient = contributor.evaluate(realmAsClient);
		assertTrue(deniedClient.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIRED_MISSING), deniedClient.reasonCodes());

		AuthorizationRequest clientRole = withExplicitGrants(principal,
				List.of(RoleGrant.client("customer-api", "ADMIN")),
				List.of(RoleRequirement.client("customer-api", "ADMIN")));
		assertTrue(contributor.evaluate(clientRole).isAllowed());

		AuthorizationRequest clientAsRealm = withExplicitGrants(principal,
				List.of(RoleGrant.client("customer-api", "ADMIN")), List.of(RoleRequirement.realm("ADMIN")));
		assertTrue(contributor.evaluate(clientAsRealm).isDenied());

		AuthorizationRequest otherClient = withExplicitGrants(principal,
				List.of(RoleGrant.client("customer-api", "ADMIN")),
				List.of(RoleRequirement.client("billing-api", "ADMIN")));
		assertTrue(contributor.evaluate(otherClient).isDenied());

		AuthorizationRequest configuredFromPrincipal = AuthorizationRequest.builder(
				AuthenticationContext.builder("alice").role("ADMIN").build(), REPORT, READ)
			.requiredPermission(Permission.of("CLIENT_ADMIN_READ"))
			.build();
		assertTrue(contributor.evaluate(configuredFromPrincipal).isDenied(),
				"a client-role mapping must not apply to a configured role");

		DefaultRoleMappingRegistry configuredRegistry = new DefaultRoleMappingRegistry();
		configuredRegistry.mapPermission(Role.configured("ADMIN"), REPORT_READ);
		RbacAuthorizationContributor configuredContributor = new RbacAuthorizationContributor(configuredRegistry);
		AuthorizationRequest configuredRead = AuthorizationRequest.builder(
				AuthenticationContext.builder("alice").role("ADMIN").build(), REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build();
		assertTrue(configuredContributor.evaluate(configuredRead).isAllowed());
		assertTrue(configuredContributor.evaluate(withExplicitGrants(principal,
				List.of(RoleGrant.realm("ADMIN")), List.of(RoleRequirement.configured("ADMIN")))).isDenied());
		assertTrue(contributor.evaluate(withExplicitGrants(principal,
				List.of(RoleGrant.client("customer-api", "ADMIN")), List.of(RoleRequirement.role("ADMIN"))))
			.isAllowed());
	}

	@Test
	void appliesTenantScopedGrantsHierarchyAndMappings() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Role tenantAdmin = Role.realm("TENANT_ADMIN");
		Role tenantViewer = Role.realm("TENANT_VIEWER");
		Permission tenantRead = Permission.of("TENANT_REPORT_READ");
		registry.addHierarchy(RoleHierarchyLink.of(tenantAdmin, tenantViewer, tenantA));
		registry.mapPermission(RolePermissionMapping.of(tenantAdmin, tenantRead, tenantA));
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext principal = AuthenticationContext.builder("alice").build();

		AuthorizationRequest.Builder tenantRequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantA)
			.requiredPermission(tenantRead);
		RbacAuthorizationAttributes.roleGrants(tenantRequest,
				List.of(RoleGrant.realm("TENANT_ADMIN").atTenant(tenantA)));
		RbacAuthorizationAttributes.requiredRoles(tenantRequest,
				List.of(RoleRequirement.realm("TENANT_ADMIN").atTenant(tenantA)));
		assertTrue(contributor.evaluate(tenantRequest.build()).isAllowed());

		AuthorizationRequest.Builder wrongTenant = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB)
			.requiredPermission(tenantRead);
		RbacAuthorizationAttributes.roleGrants(wrongTenant,
				List.of(RoleGrant.realm("TENANT_ADMIN").atTenant(tenantA)));
		RbacAuthorizationAttributes.requiredRoles(wrongTenant,
				List.of(RoleRequirement.realm("TENANT_ADMIN").atTenant(tenantA)));
		assertTrue(contributor.evaluate(wrongTenant.build()).isDenied());

		AuthorizationRequest.Builder globalGrantTenantA = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantA)
			.requiredPermission(tenantRead);
		RbacAuthorizationAttributes.roleGrants(globalGrantTenantA, List.of(RoleGrant.realm("TENANT_ADMIN")));
		RbacAuthorizationAttributes.requiredRoles(globalGrantTenantA,
				List.of(RoleRequirement.realm("TENANT_VIEWER").atTenant(tenantA)));
		assertTrue(contributor.evaluate(globalGrantTenantA.build()).isAllowed());

		AuthorizationRequest.Builder globalGrantTenantB = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB)
			.requiredPermission(tenantRead);
		RbacAuthorizationAttributes.roleGrants(globalGrantTenantB, List.of(RoleGrant.realm("TENANT_ADMIN")));
		RbacAuthorizationAttributes.requiredRoles(globalGrantTenantB,
				List.of(RoleRequirement.realm("TENANT_VIEWER").atTenant(tenantA)));
		assertTrue(contributor.evaluate(globalGrantTenantB.build()).isDenied(),
				"tenant-scoped mappings and hierarchy links must not apply to another tenant");
	}

	@Test
	void mappingAndHierarchyChangesInvalidateDecisionsSafely() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext principal = AuthenticationContext.builder("alice").build();
		Role admin = Role.realm("ADMIN");
		Role viewer = Role.realm("VIEWER");
		Permission export = Permission.of("REPORT_EXPORT");

		AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(request, List.of(RoleGrant.realm("ADMIN")));
		RbacAuthorizationAttributes.requiredRoles(request, List.of(RoleRequirement.realm("VIEWER")));
		request.requiredPermission(export);
		AuthorizationRequest exportRequest = request.build();

		AuthorizationDecision initial = contributor.evaluate(exportRequest);
		assertTrue(initial.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIRED_MISSING), initial.reasonCodes());

		registry.addHierarchy(admin, viewer);
		AuthorizationDecision hierarchyDenied = contributor.evaluate(exportRequest);
		assertTrue(hierarchyDenied.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_PERMISSION_MISSING), hierarchyDenied.reasonCodes());

		registry.mapPermission(viewer, export);
		assertTrue(contributor.evaluate(exportRequest).isAllowed());

		registry.unmapPermission(RolePermissionMapping.of(viewer, export));
		assertTrue(contributor.evaluate(exportRequest).isDenied());

		registry.replaceMappings(List.of(), List.of(RolePermissionMapping.of(viewer, export)));
		AuthorizationDecision noHierarchy = contributor.evaluate(exportRequest);
		assertTrue(noHierarchy.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIRED_MISSING), noHierarchy.reasonCodes());

		registry.addHierarchy(admin, viewer);
		assertTrue(contributor.evaluate(exportRequest).isAllowed());
		registry.clear();
		assertTrue(contributor.evaluate(exportRequest).isDenied());
	}

	@Test
	void abstainsWithoutRequirementsAndComposesWithCoordinatorDenyByDefault() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.mapPermission(Role.configured("ADMIN"), REPORT_READ);
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry);
		AuthenticationContext principal = AuthenticationContext.builder("alice").role("ADMIN").build();

		AuthorizationDecision notApplicable = contributor.evaluate(
				AuthorizationRequest.builder(principal, REPORT, READ).build());
		assertFalse(notApplicable.isAllowed());
		assertFalse(notApplicable.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_REQUIREMENT_NOT_APPLICABLE), notApplicable.reasonCodes());

		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(contributor));
		AuthorizationDecision noExplicitAllow = coordinator.authorize(
				AuthorizationRequest.builder(principal, REPORT, READ).build());
		assertTrue(noExplicitAllow.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noExplicitAllow.reasonCodes());

		AuthorizationDecision allowed = coordinator.authorize(
				AuthorizationRequest.builder(principal, REPORT, READ).requiredPermission(REPORT_READ).build());
		assertTrue(allowed.isAllowed());

		DefaultAuthorizationCoordinator denyingCoordinator = new DefaultAuthorizationCoordinator(
				List.<com.shvmpk.sudarshan.core.authorization.AuthorizationContributor>of(contributor,
						candidate -> candidate.attributes().containsKey("blocked")
								? AuthorizationDecision.deny("BLOCKED")
								: AuthorizationDecision.abstain("NOT_BLOCKED")));
		AuthorizationDecision deniedByPolicy = denyingCoordinator.authorize(
				AuthorizationRequest.builder(principal, REPORT, READ)
					.requiredPermission(REPORT_READ)
					.attribute("blocked", true)
					.build());
		assertTrue(deniedByPolicy.isDenied());
		assertEquals(List.of("BLOCKED"), deniedByPolicy.reasonCodes());
	}

	@Test
	void trustedRoleSourcesAreCombinedAndInvalidSourcesFailClosed() {
		DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
		registry.mapPermission(Role.client("customer-api", "AUDITOR"), REPORT_READ);
		RoleGrantSource additional = request -> List.of(RoleGrant.client("customer-api", "AUDITOR"));
		RbacAuthorizationContributor contributor = new RbacAuthorizationContributor(registry, List.of(additional));
		AuthenticationContext principal = AuthenticationContext.builder("service-1").build();
		AuthorizationRequest request = withExplicitGrants(principal, List.of(),
				List.of(RoleRequirement.client("customer-api", "AUDITOR")));
		assertTrue(contributor.evaluate(request).isAllowed());

		RoleGrantSource throwing = candidate -> {
			throw new IllegalStateException("do-not-leak-token-value");
		};
		RbacAuthorizationContributor failingContributor = new RbacAuthorizationContributor(registry,
				List.of(throwing));
		AuthorizationDecision failure = failingContributor.evaluate(request);
		assertTrue(failure.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_SOURCE_FAILED), failure.reasonCodes());

		RoleGrantSource nullResult = candidate -> null;
		assertEquals(List.of(RbacReasonCodes.ROLE_SOURCE_FAILED),
				new RbacAuthorizationContributor(registry, List.of(nullResult)).evaluate(request).reasonCodes());

		RoleGrantSource nullElement = candidate -> java.util.Arrays.asList((RoleGrant) null);
		assertEquals(List.of(RbacReasonCodes.ROLE_SOURCE_FAILED),
				new RbacAuthorizationContributor(registry, List.of(nullElement)).evaluate(request).reasonCodes());

		AuthorizationRequest malformedGrants = AuthorizationRequest.builder(principal, REPORT, READ)
			.attribute(RbacAuthorizationAttributes.ROLE_GRANTS, "untrusted-shape")
			.requiredPermission(REPORT_READ)
			.build();
		assertEquals(List.of(RbacReasonCodes.ROLE_SOURCE_FAILED),
				contributor.evaluate(malformedGrants).reasonCodes());
		assertThrows(NullPointerException.class, () -> contributor.evaluate(null));
		assertThrows(NullPointerException.class, () -> new RbacAuthorizationContributor(null));
		assertThrows(NullPointerException.class,
				() -> new RbacAuthorizationContributor(registry, List.of((RoleGrantSource) null)));
	}

	private static AuthorizationRequest withExplicitGrants(AuthenticationContext principal,
			List<RoleGrant> grants, List<RoleRequirement> requiredRoles) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.roleGrants(builder, grants);
		RbacAuthorizationAttributes.requiredRoles(builder, requiredRoles);
		return builder.build();
	}

}
