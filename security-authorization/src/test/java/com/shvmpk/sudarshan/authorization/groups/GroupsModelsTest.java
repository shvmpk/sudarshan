package com.shvmpk.sudarshan.authorization.groups;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupsModelsTest {

	@Test
	void validatesAndComparesGroupIdentities() {
		Group finance = Group.of("/finance/accounts");
		assertEquals("/finance/accounts", finance.name());
		assertEquals(Group.of("/finance/accounts"), finance);
		assertEquals(Group.of("/finance/accounts").hashCode(), finance.hashCode());
		assertNotEquals(finance, Group.of("/finance"));
		assertTrue(finance.toString().contains("/finance/accounts"));

		assertThrows(NullPointerException.class, () -> Group.of(null));
		assertThrows(IllegalArgumentException.class, () -> Group.of(" "));
		assertThrows(IllegalArgumentException.class, () -> Group.of("bad\ngroup"));
	}

	@Test
	void matchesGroupRequirementsAndTenantScopedMemberships() {
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Group finance = Group.of("FINANCE");
		Group auditor = Group.of("AUDITOR");

		GroupRequirement requirement = GroupRequirement.group("FINANCE");
		assertTrue(requirement.matches(finance));
		assertFalse(requirement.matches(auditor));
		assertEquals(GroupRequirement.of(finance), requirement);
		assertTrue(requirement.tenant().isEmpty());
		assertEquals(tenantA, requirement.atTenant(tenantA).tenant().orElseThrow());

		GroupMembership global = GroupMembership.of("FINANCE");
		GroupMembership scoped = GroupMembership.of(finance).atTenant(tenantA);
		assertTrue(global.isActiveFor(Optional.empty()));
		assertTrue(global.isActiveFor(Optional.of(tenantB)));
		assertTrue(scoped.isActiveFor(Optional.of(tenantA)));
		assertFalse(scoped.isActiveFor(Optional.of(tenantB)));
		assertFalse(scoped.isActiveFor(Optional.empty()));
		assertEquals(GroupMembership.of("FINANCE"), global);
		assertEquals(tenantA, scoped.tenant().orElseThrow());

		assertThrows(NullPointerException.class, () -> GroupMembership.of((Group) null));
		assertThrows(IllegalArgumentException.class, () -> GroupMembership.of(" "));
		assertThrows(NullPointerException.class, () -> GroupMembership.of(finance).atTenant(null));
		assertThrows(NullPointerException.class, () -> GroupRequirement.of(null));
		assertThrows(IllegalArgumentException.class, () -> GroupRequirement.group(""));
		assertThrows(NullPointerException.class, () -> requirement.atTenant(null));
	}

	@Test
	void validatesHierarchyLinksAndRoleAndPermissionMappings() {
		TenantContext tenant = TenantContext.of("tenant-a");
		Group parent = Group.of("FINANCE");
		Group child = Group.of("ACCOUNTS");
		Role role = Role.realm("REPORT_VIEWER");
		Permission permission = Permission.of("REPORT_READ");

		GroupHierarchyLink globalLink = GroupHierarchyLink.of(child, parent);
		GroupHierarchyLink tenantLink = GroupHierarchyLink.of(child, parent, tenant);
		assertEquals(child, globalLink.group());
		assertEquals(parent, globalLink.impliedGroup());
		assertTrue(globalLink.tenant().isEmpty());
		assertEquals(tenant, tenantLink.tenant().orElseThrow());
		assertNotEquals(globalLink, tenantLink);
		assertThrows(NullPointerException.class, () -> GroupHierarchyLink.of(null, parent));
		assertThrows(NullPointerException.class, () -> GroupHierarchyLink.of(child, null, null));

		GroupRoleMapping globalRole = GroupRoleMapping.of(child, role);
		GroupRoleMapping tenantRole = GroupRoleMapping.of(child, role, tenant);
		assertEquals(child, globalRole.group());
		assertEquals(role, globalRole.role());
		assertTrue(globalRole.tenant().isEmpty());
		assertEquals(tenant, tenantRole.tenant().orElseThrow());
		assertNotEquals(globalRole, tenantRole);
		assertThrows(NullPointerException.class, () -> GroupRoleMapping.of(null, role));
		assertThrows(NullPointerException.class, () -> GroupRoleMapping.of(child, null));

		GroupPermissionMapping globalPermission = GroupPermissionMapping.of(child, permission);
		GroupPermissionMapping tenantPermission = GroupPermissionMapping.of(child, permission, tenant);
		assertEquals(child, globalPermission.group());
		assertEquals(permission, globalPermission.permission());
		assertTrue(globalPermission.tenant().isEmpty());
		assertEquals(tenant, tenantPermission.tenant().orElseThrow());
		assertNotEquals(globalPermission, tenantPermission);
		assertThrows(NullPointerException.class, () -> GroupPermissionMapping.of(null, permission));
		assertThrows(NullPointerException.class, () -> GroupPermissionMapping.of(child, null));
	}

	@Test
	void storesGroupAttributesImmutablyAndPreservesRequestFields() {
		AuthenticationContext principal = AuthenticationContext.builder("user-1").group("FINANCE").build();
		TenantContext tenant = TenantContext.of("tenant-a");
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("resourceTenant", "validated");
		AuthorizationRequest request = AuthorizationRequest.builder(principal,
				Resource.of("report", "annual-2026"), Action.of("READ"))
			.tenant(tenant)
			.applicationId("customer-app")
			.correlationId(new CorrelationId("corr-1"))
			.requiredPermission(Permission.of("REPORT_READ"))
			.attributes(attributes)
			.build();

		AuthorizationRequest enriched = GroupAuthorizationAttributes.withRequiredGroups(
				GroupAuthorizationAttributes.withMemberships(request, List.of(GroupMembership.of("FINANCE")
					.atTenant(tenant))),
				List.of(GroupRequirement.group("FINANCE")));

		assertEquals(principal, enriched.principal());
		assertEquals(request.resource(), enriched.resource());
		assertEquals(request.action(), enriched.action());
		assertEquals(Optional.of(tenant), enriched.tenant());
		assertEquals(request.applicationId(), enriched.applicationId());
		assertEquals(request.correlationId(), enriched.correlationId());
		assertEquals(Set.of(Permission.of("REPORT_READ")), enriched.requiredPermissions());
		assertEquals("validated", enriched.attributes().get("resourceTenant"));
		assertEquals(List.of(GroupRequirement.group("FINANCE")),
				GroupAuthorizationAttributes.requiredGroups(enriched));
		assertEquals(List.of(GroupMembership.of("FINANCE").atTenant(tenant)),
				GroupAuthorizationAttributes.memberships(enriched).orElseThrow());
		assertTrue(GroupAuthorizationAttributes.memberships(request).isEmpty());
		assertThrows(UnsupportedOperationException.class, () -> GroupAuthorizationAttributes
			.memberships(enriched)
			.orElseThrow()
			.add(GroupMembership.of("OTHER")));
		assertThrows(UnsupportedOperationException.class,
				() -> GroupAuthorizationAttributes.requiredGroups(enriched).add(GroupRequirement.group("OTHER")));
	}

	@Test
	void rejectsMalformedGroupAttributesAndNullInputs() {
		AuthenticationContext principal = AuthenticationContext.of("user-1");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, Resource.of("report"),
				Action.of("READ"));
		assertThrows(NullPointerException.class,
				() -> GroupAuthorizationAttributes.memberships(null, List.of()));
		assertThrows(NullPointerException.class,
				() -> GroupAuthorizationAttributes.requiredGroups(null, List.of()));
		assertThrows(NullPointerException.class, () -> GroupAuthorizationAttributes.memberships(builder,
				java.util.Arrays.asList((GroupMembership) null)));
		assertThrows(NullPointerException.class, () -> GroupAuthorizationAttributes.requiredGroups(builder,
				java.util.Arrays.asList((GroupRequirement) null)));

		AuthorizationRequest malformedMemberships = builder
			.attribute(GroupAuthorizationAttributes.GROUP_MEMBERSHIPS, "not-a-list")
			.build();
		assertThrows(IllegalArgumentException.class,
				() -> GroupAuthorizationAttributes.memberships(malformedMemberships));
		AuthorizationRequest malformedGroups = AuthorizationRequest.builder(principal, Resource.of("report"),
				Action.of("READ"))
			.attribute(GroupAuthorizationAttributes.REQUIRED_GROUPS, List.of("bad"))
			.build();
		assertThrows(IllegalArgumentException.class,
				() -> GroupAuthorizationAttributes.requiredGroups(malformedGroups));
		assertThrows(NullPointerException.class,
				() -> GroupAuthorizationAttributes.withRequiredGroups(null, List.of()));
	}

	@Test
	void defaultMembershipSourceUsesExplicitMembershipsOrPrincipalGroups() {
		DefaultGroupMembershipSource source = new DefaultGroupMembershipSource();
		AuthenticationContext principal = AuthenticationContext.builder("user-1").group("FINANCE").build();
		Resource resource = Resource.of("report");
		Action action = Action.of("READ");

		AuthorizationRequest fallback = AuthorizationRequest.builder(principal, resource, action).build();
		assertEquals(List.of(GroupMembership.of("FINANCE")), List.copyOf(source.resolve(fallback)));

		AuthorizationRequest explicit = GroupAuthorizationAttributes.memberships(
				AuthorizationRequest.builder(principal, resource, action),
				List.of(GroupMembership.of("AUDITOR")))
			.build();
		assertEquals(List.of(GroupMembership.of("AUDITOR")), List.copyOf(source.resolve(explicit)));

		AuthorizationRequest explicitEmpty = GroupAuthorizationAttributes.memberships(
				AuthorizationRequest.builder(principal, resource, action), List.of())
			.build();
		assertTrue(source.resolve(explicitEmpty).isEmpty());
		assertThrows(NullPointerException.class, () -> source.resolve(null));
	}

	@Test
	void buildsValidatedEndpointGroupRules() {
		EndpointGroupRule rule = EndpointGroupRule.builder("/api/finance/**")
			.method(" get ")
			.method("POST")
			.requiredGroup(GroupRequirement.group("FINANCE"))
			.requiredGroup(GroupRequirement.group("/finance/accounts"))
			.build();

		assertEquals("/api/finance/**", rule.pathPattern());
		assertEquals(List.of("GET", "POST"), new ArrayList<>(rule.httpMethods()));
		assertEquals(Set.of(GroupRequirement.group("FINANCE"),
				GroupRequirement.group("/finance/accounts")), rule.requiredGroups());
		assertThrows(UnsupportedOperationException.class,
				() -> rule.requiredGroups().add(GroupRequirement.group("OTHER")));
		assertThrows(UnsupportedOperationException.class, () -> rule.httpMethods().add("DELETE"));
		assertEquals(EndpointGroupRule.of("/api/reports", GroupRequirement.group("VIEWER")),
				EndpointGroupRule.builder("/api/reports")
					.requiredGroup(GroupRequirement.group("VIEWER"))
					.build());

		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("api/admin")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("/api/admin?x=1")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("/api//admin")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("/api/../admin")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("/api/admin")
			.method("INVALID")
			.requiredGroup(GroupRequirement.group("ADMIN"))
			.build());
		assertThrows(IllegalArgumentException.class, () -> EndpointGroupRule.builder("/api/admin")
			.requiredGroups(List.of())
			.build());
		assertThrows(NullPointerException.class,
				() -> EndpointGroupRule.builder("/api/admin").requiredGroup(null));
		assertThrows(NullPointerException.class, () -> EndpointGroupRule.builder("/api/admin").method(null));
	}
}
