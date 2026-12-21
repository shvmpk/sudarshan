package com.shvmpk.sudarshan.authorization.permissions;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionGrantSource;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionMapping;
import com.shvmpk.sudarshan.authorization.groups.GroupRoleGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionMapping;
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

class PermissionAuthorizationContributorTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Resource INVOICE = Resource.of("invoice", "inv-1");

	private static final Action READ = Action.of("READ");

	private static final Action EXPORT = Action.of("EXPORT");

	private static final Action APPROVE = Action.of("APPROVE");

	private static final Action DELETE = Action.of("DELETE");

	private static final Permission REPORT_READ = Permission.of("REPORT_READ");

	private static final Permission REPORT_EXPORT = Permission.of("REPORT_EXPORT");

	private static final Permission INVOICE_APPROVE = Permission.of("INVOICE_APPROVE");

	private static final Permission INVOICE_DELETE = Permission.of("INVOICE_DELETE");

	private static final Permission UNKNOWN = Permission.of("CUSTOM_UNKNOWN_PERMISSION");

	@Test
	void evaluatesApplicationDefinedPermissionsAndDeniesUnknownOrInapplicablePermissions() {
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		registry.define(PermissionDefinition.of(REPORT_READ, REPORT, READ));
		registry.define(PermissionDefinition.of(REPORT_EXPORT, Resource.of("report"), EXPORT));
		PermissionGrantSource source = request -> List.of(REPORT_READ);
		PermissionAuthorizationContributor contributor = new PermissionAuthorizationContributor(registry,
				List.of(source));
		AuthenticationContext principal = AuthenticationContext.builder("alice").build();

		AuthorizationDecision allowed = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIREMENT_SATISFIED), allowed.reasonCodes());

		AuthorizationDecision missingGrant = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, EXPORT)
			.requiredPermission(REPORT_EXPORT)
			.build());
		assertTrue(missingGrant.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIRED_MISSING), missingGrant.reasonCodes());

		AuthorizationDecision unknown = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.requiredPermission(UNKNOWN)
			.build());
		assertTrue(unknown.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_UNKNOWN), unknown.reasonCodes());

		AuthorizationDecision inapplicable = contributor.evaluate(AuthorizationRequest
			.builder(principal, INVOICE, READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(inapplicable.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE), inapplicable.reasonCodes());

		AuthorizationDecision wrongResourceInstance = contributor.evaluate(AuthorizationRequest
			.builder(principal, Resource.of("report", "other"), READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(wrongResourceInstance.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE),
				wrongResourceInstance.reasonCodes());

		AuthorizationDecision resolvedByResourceAndAction = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.build());
		assertTrue(resolvedByResourceAndAction.isAllowed());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIREMENT_SATISFIED),
				resolvedByResourceAndAction.reasonCodes());

		AuthorizationDecision notApplicable = contributor.evaluate(AuthorizationRequest
			.builder(principal, INVOICE, DELETE)
			.build());
		assertFalse(notApplicable.isAllowed());
		assertFalse(notApplicable.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIREMENT_NOT_APPLICABLE),
				notApplicable.reasonCodes());

		PermissionAuthorizationContributor noSources = new PermissionAuthorizationContributor(registry);
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIRED_MISSING), noSources
			.evaluate(AuthorizationRequest.builder(principal, REPORT, READ)
				.requiredPermission(REPORT_READ)
				.build())
			.reasonCodes());

		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(contributor));
		AuthorizationDecision noExplicitAllow = coordinator.authorize(AuthorizationRequest
			.builder(principal, INVOICE, DELETE)
			.build());
		assertTrue(noExplicitAllow.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noExplicitAllow.reasonCodes());
	}

	@Test
	void supportsRoleAndGroupMappingsAndReflectsMappingChangesImmediately() {
		DefaultPermissionRegistry permissions = new DefaultPermissionRegistry();
		permissions.define(PermissionDefinition.of(REPORT_READ, REPORT, READ));
		permissions.define(PermissionDefinition.of(REPORT_EXPORT, REPORT, EXPORT));
		permissions.define(PermissionDefinition.of(INVOICE_APPROVE, INVOICE, APPROVE));
		DefaultRoleMappingRegistry roles = new DefaultRoleMappingRegistry();
		DefaultGroupMappingRegistry groups = new DefaultGroupMappingRegistry();
		Role analyst = Role.configured("ANALYST");
		Group finance = Group.of("FINANCE");
		roles.mapPermission(analyst, REPORT_READ);
		groups.mapPermission(finance, REPORT_EXPORT);
		RolePermissionGrantSource roleSource = new RolePermissionGrantSource(roles);
		GroupPermissionGrantSource groupSource = new GroupPermissionGrantSource(groups);
		PermissionAuthorizationContributor contributor = new PermissionAuthorizationContributor(permissions,
				List.of(roleSource, groupSource));
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.role("ANALYST")
			.group("FINANCE")
			.build();

		assertTrue(contributor.evaluate(AuthorizationRequest.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build())
			.isAllowed());
		assertTrue(contributor.evaluate(AuthorizationRequest.builder(principal, REPORT, EXPORT)
			.requiredPermission(REPORT_EXPORT)
			.build())
			.isAllowed());

		roles.unmapPermission(RolePermissionMapping.of(analyst, REPORT_READ));
		AuthorizationDecision roleMappingRemoved = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(roleMappingRemoved.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIRED_MISSING),
				roleMappingRemoved.reasonCodes());

		groups.unmapPermission(GroupPermissionMapping.of(finance, REPORT_EXPORT));
		assertTrue(contributor.evaluate(AuthorizationRequest.builder(principal, REPORT, EXPORT)
			.requiredPermission(REPORT_EXPORT)
			.build())
			.isDenied());

		roles.mapPermission(analyst, REPORT_READ);
		assertTrue(contributor.evaluate(AuthorizationRequest.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build())
			.isAllowed());

		permissions.define(PermissionDefinition.of(REPORT_READ, INVOICE, READ));
		AuthorizationDecision definitionOverridden = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(definitionOverridden.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE),
				definitionOverridden.reasonCodes());

		permissions.remove(PermissionDefinition.of(REPORT_READ, INVOICE, READ));
		AuthorizationDecision definitionRemoved = contributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(definitionRemoved.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_UNKNOWN), definitionRemoved.reasonCodes());

		groups.mapRole(finance, analyst);
		permissions.define(PermissionDefinition.of(INVOICE_APPROVE, INVOICE, APPROVE));
		roles.mapPermission(analyst, INVOICE_APPROVE);
		RolePermissionGrantSource groupBackedRoleSource = new RolePermissionGrantSource(roles,
				List.of(new GroupRoleGrantSource(groups)));
		PermissionAuthorizationContributor groupRoleContributor = new PermissionAuthorizationContributor(
				permissions, List.of(groupBackedRoleSource));
		assertTrue(groupRoleContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, APPROVE)
			.requiredPermission(INVOICE_APPROVE)
			.build())
			.isAllowed());
	}

	@Test
	void appliesTenantAndApplicationScopingToDefinitionsAndMappings() {
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		DefaultPermissionRegistry permissions = new DefaultPermissionRegistry();
		permissions.define(PermissionDefinition.of(REPORT_READ, REPORT, READ));
		permissions.define(PermissionDefinition.of(REPORT_READ, REPORT, EXPORT).atTenant(tenantA));
		PermissionGrantSource source = request -> List.of(REPORT_READ);
		PermissionAuthorizationContributor definitionContributor = new PermissionAuthorizationContributor(
				permissions, List.of(source));
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.role("ANALYST")
			.group("FINANCE")
			.build();

		assertTrue(definitionContributor.evaluate(AuthorizationRequest.builder(principal, REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build())
			.isAllowed());
		assertTrue(definitionContributor.evaluate(AuthorizationRequest.builder(principal, REPORT, EXPORT)
			.tenant(tenantA)
			.requiredPermission(REPORT_READ)
			.build())
			.isAllowed());
		AuthorizationDecision tenantOverride = definitionContributor.evaluate(AuthorizationRequest
			.builder(principal, REPORT, READ)
			.tenant(tenantA)
			.requiredPermission(REPORT_READ)
			.build());
		assertTrue(tenantOverride.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE), tenantOverride.reasonCodes());
		assertTrue(definitionContributor.evaluate(AuthorizationRequest.builder(principal, REPORT, READ)
			.tenant(tenantB)
			.requiredPermission(REPORT_READ)
			.build())
			.isAllowed());

		DefaultRoleMappingRegistry roles = new DefaultRoleMappingRegistry();
		permissions.define(PermissionDefinition.of(INVOICE_APPROVE, INVOICE, APPROVE));
		roles.mapPermission(RolePermissionMapping.ofApplication(Role.configured("ANALYST"), INVOICE_APPROVE,
				"billing-app"));
		PermissionAuthorizationContributor roleContributor = new PermissionAuthorizationContributor(permissions,
				List.of(new RolePermissionGrantSource(roles)));
		assertTrue(roleContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, APPROVE)
			.applicationId("billing-app")
			.requiredPermission(INVOICE_APPROVE)
			.build())
			.isAllowed());
		assertTrue(roleContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, APPROVE)
			.applicationId("other-app")
			.requiredPermission(INVOICE_APPROVE)
			.build())
			.isDenied());
		assertTrue(roleContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, APPROVE)
			.requiredPermission(INVOICE_APPROVE)
			.build())
			.isDenied());

		DefaultGroupMappingRegistry groups = new DefaultGroupMappingRegistry();
		permissions.define(PermissionDefinition.of(INVOICE_DELETE, INVOICE, DELETE));
		groups.mapPermission(GroupPermissionMapping.of(Group.of("FINANCE"), INVOICE_DELETE, tenantA,
				"billing-app"));
		PermissionAuthorizationContributor groupContributor = new PermissionAuthorizationContributor(permissions,
				List.of(new GroupPermissionGrantSource(groups)));
		assertTrue(groupContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, DELETE)
			.tenant(tenantA)
			.applicationId("billing-app")
			.requiredPermission(INVOICE_DELETE)
			.build())
			.isAllowed());
		assertTrue(groupContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, DELETE)
			.tenant(tenantA)
			.requiredPermission(INVOICE_DELETE)
			.build())
			.isDenied());
		assertTrue(groupContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, DELETE)
			.tenant(tenantB)
			.applicationId("billing-app")
			.requiredPermission(INVOICE_DELETE)
			.build())
			.isDenied());
		assertTrue(groupContributor.evaluate(AuthorizationRequest.builder(principal, INVOICE, DELETE)
			.applicationId("billing-app")
			.requiredPermission(INVOICE_DELETE)
			.build())
			.isDenied());
	}

	@Test
	void failsClosedOnInvalidOrFailingSourcesAndRegistryFailures() {
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		registry.define(PermissionDefinition.of(REPORT_READ, REPORT, READ));
		AuthorizationRequest request = AuthorizationRequest
			.builder(AuthenticationContext.of("alice"), REPORT, READ)
			.requiredPermission(REPORT_READ)
			.build();
		PermissionGrantSource throwing = candidate -> {
			throw new IllegalStateException("do-not-leak-sensitive-source-detail");
		};
		AuthorizationDecision sourceFailure = new PermissionAuthorizationContributor(registry, List.of(throwing))
			.evaluate(request);
		assertTrue(sourceFailure.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_SOURCE_FAILED), sourceFailure.reasonCodes());

		PermissionGrantSource nullResult = candidate -> null;
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_SOURCE_FAILED),
				new PermissionAuthorizationContributor(registry, List.of(nullResult)).evaluate(request)
					.reasonCodes());
		PermissionGrantSource nullElement = candidate -> Arrays.asList((Permission) null);
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_SOURCE_FAILED),
				new PermissionAuthorizationContributor(registry, List.of(nullElement)).evaluate(request)
					.reasonCodes());

		PermissionRegistry failingRegistry = new PermissionRegistry() {
			@Override
			public long revision() {
				return 0;
			}

			@Override
			public PermissionSnapshot snapshot() {
				throw new IllegalStateException("do-not-leak-registry-detail");
			}

			@Override
			public void define(PermissionDefinition definition) {
			}

			@Override
			public boolean remove(PermissionDefinition definition) {
				return false;
			}

			@Override
			public void replaceDefinitions(Collection<PermissionDefinition> definitions) {
			}
		};
		AuthorizationDecision evaluationFailure = new PermissionAuthorizationContributor(failingRegistry,
				List.of(candidate -> Set.of(REPORT_READ)))
			.evaluate(request);
		assertTrue(evaluationFailure.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_EVALUATION_FAILED),
				evaluationFailure.reasonCodes());

		assertThrows(NullPointerException.class, () -> new PermissionAuthorizationContributor(null));
		assertThrows(NullPointerException.class,
				() -> new PermissionAuthorizationContributor(registry, (Collection<PermissionGrantSource>) null));
		assertThrows(NullPointerException.class,
				() -> new PermissionAuthorizationContributor(registry, List.of((PermissionGrantSource) null)));
		assertThrows(NullPointerException.class,
				() -> new PermissionAuthorizationContributor(registry).evaluate(null));
	}

}
