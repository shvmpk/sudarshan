package com.shvmpk.sudarshan.authorization.groups;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.RbacReasonCodes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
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

class GroupAuthorizationContributorTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Action READ = Action.of("READ");

	@Test
	void evaluatesDirectNestedAndInheritedMembershipAndMappings() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		Group accounts = Group.of("ACCOUNTS");
		Group finance = Group.of("FINANCE");
		Role configuredViewer = Role.configured("FINANCE_VIEWER");
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		registry.addHierarchy(accounts, finance);
		registry.mapRole(finance, configuredViewer);
		registry.mapPermission(finance, read);
		registry.mapPermission(Group.of("/finance"), export);
		GroupAuthorizationContributor contributor = new GroupAuthorizationContributor(registry);

		AuthenticationContext inherited = AuthenticationContext.builder("alice").group("ACCOUNTS").build();
		AuthorizationRequest.Builder inheritedRequest = AuthorizationRequest.builder(inherited, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(inheritedRequest,
				List.of(GroupRequirement.group("ACCOUNTS"), GroupRequirement.group("FINANCE")));
		RbacAuthorizationAttributes.requiredRoles(inheritedRequest,
				List.of(RoleRequirement.configured("FINANCE_VIEWER")));
		inheritedRequest.requiredPermission(read);
		AuthorizationDecision inheritedDecision = contributor.evaluate(inheritedRequest.build());

		assertTrue(inheritedDecision.isAllowed());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIREMENT_SATISFIED,
				GroupReasonCodes.GROUP_ROLE_SATISFIED, GroupReasonCodes.GROUP_PERMISSION_SATISFIED),
				inheritedDecision.reasonCodes());

		AuthenticationContext nested = AuthenticationContext.builder("bob").group("/finance/accounts").build();
		AuthorizationRequest.Builder nestedRequest = AuthorizationRequest.builder(nested, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(nestedRequest,
				List.of(GroupRequirement.group("/finance")));
		nestedRequest.requiredPermission(export);
		assertTrue(contributor.evaluate(nestedRequest.build()).isAllowed());

		AuthorizationRequest.Builder missing = AuthorizationRequest.builder(
				AuthenticationContext.builder("carol").group("ACCOUNTS").build(), REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(missing, List.of(GroupRequirement.group("AUDITORS")));
		AuthorizationDecision denied = contributor.evaluate(missing.build());
		assertTrue(denied.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIRED_MISSING), denied.reasonCodes());
	}

	@Test
	void composesGroupMappingsWithRbacAndDeniesMissingRequirements() {
		DefaultGroupMappingRegistry groupRegistry = new DefaultGroupMappingRegistry();
		Role viewer = Role.configured("VIEWER");
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		groupRegistry.mapRole(Group.of("FINANCE"), viewer);
		groupRegistry.mapPermission(Group.of("FINANCE"), export);
		DefaultRoleMappingRegistry roleRegistry = new DefaultRoleMappingRegistry();
		roleRegistry.mapPermission(viewer, read);
		RbacAuthorizationContributor rbacContributor = new RbacAuthorizationContributor(roleRegistry,
				List.of(new GroupRoleGrantSource(groupRegistry)),
				List.of(new GroupPermissionGrantSource(groupRegistry)));
		GroupAuthorizationContributor groupContributor = new GroupAuthorizationContributor(groupRegistry);
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(groupContributor, rbacContributor));
		AuthenticationContext principal = AuthenticationContext.builder("alice").group("FINANCE").build();

		AuthorizationRequest.Builder roleAndRolePermission = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.requiredRoles(roleAndRolePermission,
				List.of(RoleRequirement.configured("VIEWER")));
		roleAndRolePermission.requiredPermission(read);
		assertTrue(coordinator.authorize(roleAndRolePermission.build()).isAllowed());

		AuthorizationRequest.Builder roleAndGroupPermission = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.requiredRoles(roleAndGroupPermission,
				List.of(RoleRequirement.configured("VIEWER")));
		roleAndGroupPermission.requiredPermission(export);
		assertTrue(coordinator.authorize(roleAndGroupPermission.build()).isAllowed());

		assertTrue(coordinator.authorize(
				AuthorizationRequest.builder(principal, REPORT, READ).requiredPermission(export).build())
			.isAllowed());

		AuthorizationDecision unknownPermission = coordinator.authorize(
				AuthorizationRequest.builder(principal, REPORT, READ).requiredPermission(Permission.of("UNKNOWN")).build());
		assertTrue(unknownPermission.isDenied());
		assertEquals(List.of(RbacReasonCodes.ROLE_PERMISSION_MISSING), unknownPermission.reasonCodes());

		AuthorizationRequest.Builder missingRole = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.requiredRoles(missingRole, List.of(RoleRequirement.configured("MISSING")));
		assertTrue(coordinator.authorize(missingRole.build()).isDenied());

		AuthenticationContext directRole = AuthenticationContext.builder("bob").role("DIRECT").build();
		AuthorizationRequest.Builder directRequest = AuthorizationRequest.builder(directRole, REPORT, READ);
		RbacAuthorizationAttributes.requiredRoles(directRequest, List.of(RoleRequirement.configured("DIRECT")));
		assertTrue(coordinator.authorize(directRequest.build()).isAllowed());
	}

	@Test
	void appliesTenantScopedMembershipsHierarchyAndMappings() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Group child = Group.of("ACCOUNTS");
		Group parent = Group.of("FINANCE");
		Role tenantViewer = Role.configured("TENANT_VIEWER");
		Permission tenantRead = Permission.of("TENANT_REPORT_READ");
		registry.addHierarchy(GroupHierarchyLink.of(child, parent, tenantA));
		registry.mapRole(GroupRoleMapping.of(parent, tenantViewer, tenantA));
		registry.mapPermission(GroupPermissionMapping.of(parent, tenantRead, tenantA));
		GroupAuthorizationContributor contributor = new GroupAuthorizationContributor(registry);
		AuthenticationContext principal = AuthenticationContext.builder("alice").build();

		AuthorizationRequest.Builder allowed = AuthorizationRequest.builder(principal, REPORT, READ).tenant(tenantA);
		GroupAuthorizationAttributes.requiredGroups(allowed,
				List.of(GroupRequirement.group("FINANCE").atTenant(tenantA)));
		RbacAuthorizationAttributes.requiredRoles(allowed,
				List.of(RoleRequirement.configured("TENANT_VIEWER").atTenant(tenantA)));
		allowed.requiredPermission(tenantRead);
		GroupAuthorizationAttributes.memberships(allowed,
				List.of(GroupMembership.of(child).atTenant(tenantA)));
		assertTrue(contributor.evaluate(allowed.build()).isAllowed());

		AuthorizationRequest.Builder wrongTenant = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB);
		GroupAuthorizationAttributes.requiredGroups(wrongTenant,
				List.of(GroupRequirement.group("FINANCE").atTenant(tenantA)));
		GroupAuthorizationAttributes.memberships(wrongTenant,
				List.of(GroupMembership.of(child).atTenant(tenantA)));
		AuthorizationDecision denied = contributor.evaluate(wrongTenant.build());
		assertTrue(denied.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIRED_MISSING), denied.reasonCodes());

		AuthorizationRequest.Builder noTenant = AuthorizationRequest.builder(principal, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(noTenant,
				List.of(GroupRequirement.group("FINANCE").atTenant(tenantA)));
		GroupAuthorizationAttributes.memberships(noTenant,
				List.of(GroupMembership.of(child).atTenant(tenantA)));
		assertTrue(contributor.evaluate(noTenant.build()).isDenied());

		AuthorizationRequest.Builder wrongTenantMapping = AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB);
		RbacAuthorizationAttributes.requiredRoles(wrongTenantMapping,
				List.of(RoleRequirement.configured("TENANT_VIEWER").atTenant(tenantA)));
		GroupAuthorizationAttributes.memberships(wrongTenantMapping,
				List.of(GroupMembership.of(parent)));
		AuthorizationDecision mappingAbstained = contributor.evaluate(wrongTenantMapping.build());
		assertFalse(mappingAbstained.isAllowed());
		assertFalse(mappingAbstained.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_ROLE_NOT_GRANTED), mappingAbstained.reasonCodes());
	}

	@Test
	void staleMembershipAndMappingChangesAreReflectedImmediately() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		AtomicReference<List<GroupMembership>> memberships = new AtomicReference<>(
				List.of(GroupMembership.of("CONTRACTOR")));
		GroupMembershipSource mutableSource = request -> memberships.get();
		GroupAuthorizationContributor contributor = new GroupAuthorizationContributor(registry,
				List.of(mutableSource));
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(contributor));
		AuthenticationContext principal = AuthenticationContext.of("alice");

		AuthorizationRequest.Builder groupRequest = AuthorizationRequest.builder(principal, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(groupRequest,
				List.of(GroupRequirement.group("CONTRACTOR")));
		AuthorizationRequest requiredContractor = groupRequest.build();
		assertTrue(coordinator.authorize(requiredContractor).isAllowed());

		memberships.set(List.of());
		AuthorizationDecision staleDenied = coordinator.authorize(requiredContractor);
		assertTrue(staleDenied.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIRED_MISSING), staleDenied.reasonCodes());

		memberships.set(List.of(GroupMembership.of("CONTRACTOR")));
		registry.mapPermission(Group.of("CONTRACTOR"), Permission.of("REPORT_EXPORT"));
		AuthorizationRequest permissionRequest = AuthorizationRequest.builder(principal, REPORT, READ)
			.requiredPermission(Permission.of("REPORT_EXPORT"))
			.build();
		assertTrue(coordinator.authorize(permissionRequest).isAllowed());

		registry.unmapPermission(GroupPermissionMapping.of(Group.of("CONTRACTOR"),
				Permission.of("REPORT_EXPORT")));
		assertTrue(coordinator.authorize(permissionRequest).isDenied());

		registry.mapRole(Group.of("CONTRACTOR"), Role.configured("VIEWER"));
		AuthorizationRequest.Builder roleRequest = AuthorizationRequest.builder(principal, REPORT, READ);
		RbacAuthorizationAttributes.requiredRoles(roleRequest, List.of(RoleRequirement.configured("VIEWER")));
		assertTrue(contributor.evaluate(roleRequest.build()).isAllowed());
		registry.unmapRole(GroupRoleMapping.of(Group.of("CONTRACTOR"), Role.configured("VIEWER")));
		assertTrue(contributor.evaluate(roleRequest.build()).isAbstained());

		registry.addHierarchy(Group.of("CONTRACTOR"), Group.of("STAFF"));
		AuthorizationRequest.Builder inheritedRequest = AuthorizationRequest.builder(principal, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(inheritedRequest,
				List.of(GroupRequirement.group("STAFF")));
		assertTrue(coordinator.authorize(inheritedRequest.build()).isAllowed());
		registry.removeHierarchy(GroupHierarchyLink.of(Group.of("CONTRACTOR"), Group.of("STAFF")));
		assertTrue(coordinator.authorize(inheritedRequest.build()).isDenied());
	}

	@Test
	void combinesTrustedSourcesAndFailsClosedOnInvalidSources() {
		DefaultGroupMappingRegistry registry = new DefaultGroupMappingRegistry();
		GroupMembershipSource additional = request -> List.of(GroupMembership.of("AUDITOR"));
		GroupAuthorizationContributor contributor = new GroupAuthorizationContributor(registry,
				List.of(additional));
		AuthenticationContext principal = AuthenticationContext.builder("alice").group("FINANCE").build();
		AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(request,
				List.of(GroupRequirement.group("FINANCE"), GroupRequirement.group("AUDITOR")));
		assertTrue(contributor.evaluate(request.build()).isAllowed());

		GroupMembershipSource throwing = candidate -> {
			throw new IllegalStateException("do-not-leak-group-source-detail");
		};
		GroupAuthorizationContributor failingContributor = new GroupAuthorizationContributor(registry,
				List.of(throwing));
		AuthorizationDecision failure = failingContributor.evaluate(request.build());
		assertTrue(failure.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_SOURCE_FAILED), failure.reasonCodes());

		GroupMembershipSource nullResult = candidate -> null;
		assertEquals(List.of(GroupReasonCodes.GROUP_SOURCE_FAILED),
				new GroupAuthorizationContributor(registry, List.of(nullResult)).evaluate(request.build())
					.reasonCodes());

		GroupMembershipSource nullElement = candidate -> java.util.Arrays.asList((GroupMembership) null);
		assertEquals(List.of(GroupReasonCodes.GROUP_SOURCE_FAILED),
				new GroupAuthorizationContributor(registry, List.of(nullElement)).evaluate(request.build())
					.reasonCodes());

		AuthorizationRequest.Builder malformedMemberships = AuthorizationRequest.builder(principal, REPORT, READ);
		GroupAuthorizationAttributes.requiredGroups(malformedMemberships,
				List.of(GroupRequirement.group("FINANCE")));
		malformedMemberships.attribute(GroupAuthorizationAttributes.GROUP_MEMBERSHIPS, "untrusted-shape");
		assertEquals(List.of(GroupReasonCodes.GROUP_SOURCE_FAILED),
				contributor.evaluate(malformedMemberships.build()).reasonCodes());

		AuthorizationRequest malformedRequirements = AuthorizationRequest.builder(principal, REPORT, READ)
			.attribute(GroupAuthorizationAttributes.REQUIRED_GROUPS, "untrusted-shape")
			.build();
		assertEquals(List.of(GroupReasonCodes.GROUP_EVALUATION_FAILED),
				contributor.evaluate(malformedRequirements).reasonCodes());

		AuthorizationDecision notApplicable = contributor
			.evaluate(AuthorizationRequest.builder(principal, REPORT, READ).build());
		assertFalse(notApplicable.isAllowed());
		assertFalse(notApplicable.isDenied());
		assertEquals(List.of(GroupReasonCodes.GROUP_REQUIREMENT_NOT_APPLICABLE),
				notApplicable.reasonCodes());

		assertThrows(NullPointerException.class, () -> contributor.evaluate(null));
		assertThrows(NullPointerException.class, () -> new GroupAuthorizationContributor(null));
		assertThrows(NullPointerException.class,
				() -> new GroupAuthorizationContributor(registry, List.of((GroupMembershipSource) null)));
		assertThrows(NullPointerException.class,
				() -> new GroupAuthorizationContributor(registry, null));
	}
}
