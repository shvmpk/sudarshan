package com.shvmpk.sudarshan.authorization.permissions;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionGrantSource;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionMapping;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionMapping;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PermissionGrantSourcesTest {

	private static final Resource REPORT = Resource.of("report");

	private static final Action READ = Action.of("READ");

	private static final Permission READ_PERMISSION = Permission.of("REPORT_READ");

	private static final Permission TENANT_PERMISSION = Permission.of("REPORT_APPROVE");

	private static final Permission APP_PERMISSION = Permission.of("REPORT_EXPORT");

	private static final Permission SCOPED_PERMISSION = Permission.of("REPORT_DOWNLOAD");

	private static final Permission AUDIT_PERMISSION = Permission.of("AUDIT_READ");

	@Test
	void resolvesRolePermissionsAcrossTenantAndApplicationScopesAndSources() {
		DefaultRoleMappingRegistry roles = new DefaultRoleMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		Role analyst = Role.configured("ANALYST");
		Role auditor = Role.configured("AUDITOR");
		roles.mapPermission(RolePermissionMapping.of(analyst, READ_PERMISSION));
		roles.mapPermission(RolePermissionMapping.of(analyst, TENANT_PERMISSION, tenantA));
		roles.mapPermission(RolePermissionMapping.ofApplication(analyst, APP_PERMISSION, "billing-app"));
		roles.mapPermission(RolePermissionMapping.of(analyst, SCOPED_PERMISSION, tenantA, "billing-app"));
		roles.mapPermission(RolePermissionMapping.of(auditor, AUDIT_PERMISSION));
		RolePermissionGrantSource source = new RolePermissionGrantSource(roles,
				List.of(request -> List.of(RoleGrant.of(auditor))));
		AuthenticationContext analystPrincipal = AuthenticationContext.builder("alice")
			.role("ANALYST")
			.build();
		AuthenticationContext plainPrincipal = AuthenticationContext.of("bob");

		assertEquals(Set.of(READ_PERMISSION, AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ).build())));
		assertEquals(Set.of(READ_PERMISSION, TENANT_PERMISSION, AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ)
					.tenant(tenantA)
					.build())));
		assertEquals(Set.of(READ_PERMISSION, AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ)
					.tenant(tenantB)
					.build())));
		assertEquals(Set.of(READ_PERMISSION, APP_PERMISSION, AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ)
					.applicationId("billing-app")
					.build())));
		assertEquals(Set.of(READ_PERMISSION, TENANT_PERMISSION, APP_PERMISSION, SCOPED_PERMISSION,
						AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ)
					.tenant(tenantA)
					.applicationId("billing-app")
					.build())));
		assertEquals(Set.of(AUDIT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(plainPrincipal, REPORT, READ).build())));

		roles.unmapPermission(RolePermissionMapping.of(analyst, READ_PERMISSION));
		assertFalse(source.resolve(AuthorizationRequest.builder(analystPrincipal, REPORT, READ).build())
			.contains(READ_PERMISSION));
	}

	@Test
	void resolvesGroupPermissionsAcrossTenantAndApplicationScopes() {
		DefaultGroupMappingRegistry groups = new DefaultGroupMappingRegistry();
		TenantContext tenantA = TenantContext.of("tenant-a");
		Group finance = Group.of("FINANCE");
		groups.mapPermission(GroupPermissionMapping.of(finance, READ_PERMISSION));
		groups.mapPermission(GroupPermissionMapping.of(finance, TENANT_PERMISSION, tenantA));
		groups.mapPermission(GroupPermissionMapping.ofApplication(finance, APP_PERMISSION, "billing-app"));
		groups.mapPermission(GroupPermissionMapping.of(finance, SCOPED_PERMISSION, tenantA, "billing-app"));
		GroupPermissionGrantSource source = new GroupPermissionGrantSource(groups);
		AuthenticationContext principal = AuthenticationContext.builder("alice").group("FINANCE").build();

		assertEquals(Set.of(READ_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(principal, REPORT, READ).build())));
		assertEquals(Set.of(READ_PERMISSION, TENANT_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(principal, REPORT, READ)
					.tenant(tenantA)
					.build())));
		assertEquals(Set.of(READ_PERMISSION, APP_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(principal, REPORT, READ)
					.applicationId("billing-app")
					.build())));
		assertEquals(Set.of(READ_PERMISSION, TENANT_PERMISSION, APP_PERMISSION, SCOPED_PERMISSION),
				Set.copyOf(source.resolve(AuthorizationRequest.builder(principal, REPORT, READ)
					.tenant(tenantA)
					.applicationId("billing-app")
					.build())));
	}

	@Test
	void roleGrantSourceFailuresFailClosedThroughPermissionEvaluation() {
		DefaultRoleMappingRegistry roles = new DefaultRoleMappingRegistry();
		roles.mapPermission(Role.configured("ANALYST"), READ_PERMISSION);
		RoleGrantSource throwing = request -> {
			throw new IllegalStateException("do-not-leak-role-source-detail");
		};
		RoleGrantSource nullResult = request -> null;
		DefaultPermissionRegistry permissions = new DefaultPermissionRegistry();
		permissions.define(PermissionDefinition.of(READ_PERMISSION, REPORT, READ));
		AuthorizationRequest request = AuthorizationRequest.builder(AuthenticationContext.of("alice"), REPORT,
				READ)
			.requiredPermission(READ_PERMISSION)
			.build();

		RolePermissionGrantSource failingSource = new RolePermissionGrantSource(roles, List.of(throwing));
		assertThrows(RuntimeException.class, () -> failingSource.resolve(request));
		PermissionAuthorizationContributor throwingContributor = new PermissionAuthorizationContributor(
				permissions, List.of(failingSource));
		AuthorizationDecision failure = throwingContributor.evaluate(request);
		assertTrue(failure.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_SOURCE_FAILED), failure.reasonCodes());

		assertThrows(RuntimeException.class,
				() -> new RolePermissionGrantSource(roles, List.of(nullResult)).resolve(request));
		assertThrows(NullPointerException.class, () -> new RolePermissionGrantSource(null));
		assertThrows(NullPointerException.class, () -> new RolePermissionGrantSource(roles, null));
		assertThrows(NullPointerException.class,
				() -> new RolePermissionGrantSource(roles, List.of((RoleGrantSource) null)));
		assertThrows(NullPointerException.class, () -> new RolePermissionGrantSource(roles).resolve(null));
	}

	@Test
	void validatesApplicationScopedRoleAndGroupPermissionMappings() {
		TenantContext tenant = TenantContext.of("tenant-a");
		Role role = Role.realm("ADMIN");
		Group group = Group.of("ADMIN");
		RolePermissionMapping roleMapping = RolePermissionMapping.of(role, READ_PERMISSION, tenant, "billing-app");
		assertEquals(role, roleMapping.role());
		assertEquals(READ_PERMISSION, roleMapping.permission());
		assertEquals(Optional.of(tenant), roleMapping.tenant());
		assertEquals(Optional.of("billing-app"), roleMapping.applicationId());
		assertEquals(RolePermissionMapping.of(role, READ_PERMISSION, tenant, "billing-app"), roleMapping);
		assertNotEquals(RolePermissionMapping.of(role, READ_PERMISSION, tenant, "other-app"), roleMapping);
		assertEquals(RolePermissionMapping.of(role, READ_PERMISSION, tenant, "billing-app").hashCode(),
				roleMapping.hashCode());
		assertTrue(roleMapping.toString().contains("billing-app"));

		GroupPermissionMapping groupMapping = GroupPermissionMapping.of(group, READ_PERMISSION, tenant,
				"billing-app");
		assertEquals(group, groupMapping.group());
		assertEquals(READ_PERMISSION, groupMapping.permission());
		assertEquals(Optional.of(tenant), groupMapping.tenant());
		assertEquals(Optional.of("billing-app"), groupMapping.applicationId());
		assertEquals(GroupPermissionMapping.of(group, READ_PERMISSION, tenant, "billing-app"), groupMapping);
		assertNotEquals(GroupPermissionMapping.of(group, READ_PERMISSION, tenant, "other-app"), groupMapping);
		assertEquals(GroupPermissionMapping.of(group, READ_PERMISSION, tenant, "billing-app").hashCode(),
				groupMapping.hashCode());
		assertTrue(groupMapping.toString().contains("billing-app"));

		assertThrows(IllegalArgumentException.class,
				() -> RolePermissionMapping.ofApplication(role, READ_PERMISSION, " "));
		assertThrows(IllegalArgumentException.class,
				() -> GroupPermissionMapping.ofApplication(group, READ_PERMISSION, " "));
		assertThrows(NullPointerException.class, () -> RolePermissionMapping.ofApplication(null, READ_PERMISSION,
				"billing-app"));
		assertThrows(NullPointerException.class, () -> RolePermissionMapping.ofApplication(role, null,
				"billing-app"));
		assertThrows(NullPointerException.class, () -> RolePermissionMapping.ofApplication(role, READ_PERMISSION,
				null));
		assertThrows(NullPointerException.class, () -> GroupPermissionMapping.ofApplication(null, READ_PERMISSION,
				"billing-app"));
		assertThrows(NullPointerException.class, () -> GroupPermissionMapping.ofApplication(group, null,
				"billing-app"));
		assertThrows(NullPointerException.class, () -> GroupPermissionMapping.ofApplication(group,
				READ_PERMISSION, null));
	}

}
