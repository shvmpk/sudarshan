package com.shvmpk.sudarshan.authorization.rbac;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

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

class RbacModelsTest {

	@Test
	void validatesAndComparesRoleIdentities() {
		Role realmAdmin = Role.realm("ADMIN");
		Role clientAdmin = Role.client("customer-api", "ADMIN");
		Role configuredAdmin = Role.configured("ADMIN");

		assertEquals("ADMIN", realmAdmin.name());
		assertEquals(RoleScope.REALM, realmAdmin.scope());
		assertTrue(realmAdmin.clientId().isEmpty());
		assertEquals("customer-api", clientAdmin.clientId().orElseThrow());
		assertEquals(RoleScope.CLIENT, clientAdmin.scope());
		assertEquals(configuredAdmin, Role.of("ADMIN"));
		assertNotEquals(realmAdmin, clientAdmin);
		assertNotEquals(clientAdmin, Role.client("other-api", "ADMIN"));
		assertEquals(realmAdmin, Role.realm("ADMIN"));
		assertEquals(realmAdmin.hashCode(), Role.realm("ADMIN").hashCode());
		assertTrue(realmAdmin.toString().contains("scope=REALM"));

		assertThrows(NullPointerException.class, () -> Role.realm(null));
		assertThrows(IllegalArgumentException.class, () -> Role.realm(" "));
		assertThrows(IllegalArgumentException.class, () -> Role.realm("bad\nrole"));
		assertThrows(NullPointerException.class, () -> Role.client(null, "ADMIN"));
		assertThrows(IllegalArgumentException.class, () -> Role.client(" ", "ADMIN"));
		assertThrows(NullPointerException.class, () -> Role.configured(null));
	}

	@Test
	void matchesRoleRequirementsByProvenanceAndTenant() {
		Role realmAdmin = Role.realm("ADMIN");
		Role clientAdmin = Role.client("customer-api", "ADMIN");
		TenantContext tenant = TenantContext.of("tenant-a");

		RoleRequirement anyAdmin = RoleRequirement.role("ADMIN");
		assertTrue(anyAdmin.matches(realmAdmin));
		assertTrue(anyAdmin.matches(clientAdmin));
		assertFalse(anyAdmin.matches(Role.realm("USER")));

		RoleRequirement realmRequirement = RoleRequirement.realm("ADMIN");
		assertTrue(realmRequirement.matches(realmAdmin));
		assertFalse(realmRequirement.matches(clientAdmin));
		assertFalse(realmRequirement.matches(Role.configured("ADMIN")));

		RoleRequirement clientRequirement = RoleRequirement.client("customer-api", "ADMIN");
		assertTrue(clientRequirement.matches(clientAdmin));
		assertFalse(clientRequirement.matches(realmAdmin));
		assertFalse(clientRequirement.matches(Role.client("other-api", "ADMIN")));

		RoleRequirement configuredRequirement = RoleRequirement.configured("ADMIN");
		assertTrue(configuredRequirement.matches(Role.configured("ADMIN")));
		assertFalse(configuredRequirement.matches(realmAdmin));

		assertEquals(RoleRequirement.of(realmAdmin), realmRequirement);
		assertEquals(RoleRequirement.of(clientAdmin), clientRequirement);
		assertEquals(tenant, realmRequirement.atTenant(tenant).tenant().orElseThrow());
		assertTrue(anyAdmin.tenant().isEmpty());
		assertThrows(NullPointerException.class, () -> realmRequirement.atTenant(null));
		assertThrows(IllegalArgumentException.class, () -> RoleRequirement.role(" "));
		assertThrows(NullPointerException.class, () -> RoleRequirement.client(null, "ADMIN"));
		assertThrows(IllegalArgumentException.class, () -> RoleRequirement.client(" ", "ADMIN"));
		assertThrows(NullPointerException.class, () -> RoleRequirement.of(null));
	}

	@Test
	void scopesRoleGrantsToTenantsWhenConfigured() {
		TenantContext tenantA = TenantContext.of("tenant-a");
		TenantContext tenantB = TenantContext.of("tenant-b");
		RoleGrant global = RoleGrant.realm("ADMIN");
		RoleGrant scoped = RoleGrant.client("customer-api", "REVIEWER").atTenant(tenantA);

		assertTrue(global.isActiveFor(java.util.Optional.empty()));
		assertTrue(global.isActiveFor(java.util.Optional.of(tenantA)));
		assertTrue(scoped.isActiveFor(java.util.Optional.of(tenantA)));
		assertFalse(scoped.isActiveFor(java.util.Optional.of(tenantB)));
		assertFalse(scoped.isActiveFor(java.util.Optional.empty()));
		assertEquals(RoleGrant.configured("ADMIN"), RoleGrant.of(Role.configured("ADMIN")));
		assertEquals(tenantA, scoped.tenant().orElseThrow());
		assertThrows(NullPointerException.class, () -> RoleGrant.of(null));
		assertThrows(NullPointerException.class, () -> scoped.atTenant(null));
	}

	@Test
	void validatesHierarchyLinksAndPermissionMappings() {
		TenantContext tenant = TenantContext.of("tenant-a");
		Role admin = Role.realm("ADMIN");
		Role viewer = Role.realm("VIEWER");
		Permission read = Permission.of("REPORT_READ");

		RoleHierarchyLink globalLink = RoleHierarchyLink.of(admin, viewer);
		RoleHierarchyLink tenantLink = RoleHierarchyLink.of(admin, viewer, tenant);
		assertEquals(admin, globalLink.role());
		assertEquals(viewer, globalLink.impliedRole());
		assertTrue(globalLink.tenant().isEmpty());
		assertEquals(tenant, tenantLink.tenant().orElseThrow());
		assertNotEquals(globalLink, tenantLink);
		assertThrows(NullPointerException.class, () -> RoleHierarchyLink.of(null, viewer));
		assertThrows(NullPointerException.class, () -> RoleHierarchyLink.of(admin, null, null));

		RolePermissionMapping globalMapping = RolePermissionMapping.of(admin, read);
		RolePermissionMapping tenantMapping = RolePermissionMapping.of(admin, read, tenant);
		assertEquals(admin, globalMapping.role());
		assertEquals(read, globalMapping.permission());
		assertTrue(globalMapping.tenant().isEmpty());
		assertEquals(tenant, tenantMapping.tenant().orElseThrow());
		assertNotEquals(globalMapping, tenantMapping);
		assertThrows(NullPointerException.class, () -> RolePermissionMapping.of(null, read));
		assertThrows(NullPointerException.class, () -> RolePermissionMapping.of(admin, null));
	}

	@Test
	void storesRbacAttributesImmutablyAndPreservesRequestFields() {
		AuthenticationContext principal = AuthenticationContext.builder("user-1").role("ADMIN").build();
		TenantContext tenant = TenantContext.of("tenant-a");
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("resourceTenant", "validated");
		AuthorizationRequest request = AuthorizationRequest
			.builder(principal, Resource.of("report", "annual-2026"), Action.of("READ"))
			.tenant(tenant)
			.applicationId("customer-app")
			.correlationId(new CorrelationId("corr-1"))
			.requiredPermission(Permission.of("REPORT_READ"))
			.attributes(attributes)
			.build();

		AuthorizationRequest enriched = RbacAuthorizationAttributes
			.withRoleGrants(
					RbacAuthorizationAttributes.withRequiredAnyRoles(
							RbacAuthorizationAttributes.withRequiredRoles(request,
									List.of(RoleRequirement.realm("ADMIN"))),
							List.of(RoleRequirement.realm("MANAGER"), RoleRequirement.realm("VIEWER"))),
					List.of(RoleGrant.realm("ADMIN")));

		assertEquals(principal, enriched.principal());
		assertEquals(request.resource(), enriched.resource());
		assertEquals(request.action(), enriched.action());
		assertEquals(java.util.Optional.of(tenant), enriched.tenant());
		assertEquals(request.applicationId(), enriched.applicationId());
		assertEquals(request.correlationId(), enriched.correlationId());
		assertEquals(Set.of(Permission.of("REPORT_READ")), enriched.requiredPermissions());
		assertEquals("validated", enriched.attributes().get("resourceTenant"));
		assertEquals(List.of(RoleRequirement.realm("ADMIN")), RbacAuthorizationAttributes.requiredRoles(enriched));
		assertEquals(List.of(RoleRequirement.realm("MANAGER"), RoleRequirement.realm("VIEWER")),
				RbacAuthorizationAttributes.requiredAnyRoles(enriched));
		assertEquals(List.of(RoleGrant.realm("ADMIN")), RbacAuthorizationAttributes.roleGrants(enriched).orElseThrow());
		assertTrue(RbacAuthorizationAttributes.roleGrants(request).isEmpty());
		assertThrows(UnsupportedOperationException.class,
				() -> RbacAuthorizationAttributes.roleGrants(enriched).orElseThrow().add(RoleGrant.realm("OTHER")));
		assertThrows(UnsupportedOperationException.class,
				() -> RbacAuthorizationAttributes.requiredRoles(enriched).add(RoleRequirement.realm("OTHER")));
		assertThrows(UnsupportedOperationException.class,
				() -> RbacAuthorizationAttributes.requiredAnyRoles(enriched).add(RoleRequirement.realm("OTHER")));
	}

	@Test
	void rejectsMalformedRbacAttributesAndNullInputs() {
		AuthenticationContext principal = AuthenticationContext.of("user-1");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, Resource.of("report"),
				Action.of("READ"));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.roleGrants(null, List.of()));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.requiredRoles(null, List.of()));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.requiredAnyRoles(null, List.of()));
		assertThrows(NullPointerException.class,
				() -> RbacAuthorizationAttributes.roleGrants(builder, java.util.Arrays.asList((RoleGrant) null)));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.requiredRoles(builder,
				java.util.Arrays.asList((RoleRequirement) null)));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.requiredAnyRoles(builder,
				java.util.Arrays.asList((RoleRequirement) null)));

		AuthorizationRequest malformedGrants = builder.attribute(RbacAuthorizationAttributes.ROLE_GRANTS, "not-a-list")
			.build();
		assertThrows(IllegalArgumentException.class, () -> RbacAuthorizationAttributes.roleGrants(malformedGrants));
		AuthorizationRequest malformedRoles = AuthorizationRequest
			.builder(principal, Resource.of("report"), Action.of("READ"))
			.attribute(RbacAuthorizationAttributes.REQUIRED_ROLES, List.of("bad"))
			.build();
		assertThrows(IllegalArgumentException.class, () -> RbacAuthorizationAttributes.requiredRoles(malformedRoles));
		AuthorizationRequest malformedAnyRoles = AuthorizationRequest
			.builder(principal, Resource.of("report"), Action.of("READ"))
			.attribute(RbacAuthorizationAttributes.REQUIRED_ANY_ROLES, "not-a-list")
			.build();
		assertThrows(IllegalArgumentException.class,
				() -> RbacAuthorizationAttributes.requiredAnyRoles(malformedAnyRoles));
		assertThrows(NullPointerException.class, () -> RbacAuthorizationAttributes.withRequiredRoles(null, List.of()));
		assertThrows(NullPointerException.class,
				() -> RbacAuthorizationAttributes.withRequiredAnyRoles(null, List.of()));
	}

	@Test
	void defaultRoleGrantSourceUsesExplicitGrantsOrConfiguredPrincipalRoles() {
		DefaultRoleGrantSource source = new DefaultRoleGrantSource();
		AuthenticationContext principal = AuthenticationContext.builder("user-1").role("ADMIN").build();
		Resource resource = Resource.of("report");
		Action action = Action.of("READ");

		AuthorizationRequest fallback = AuthorizationRequest.builder(principal, resource, action).build();
		assertEquals(List.of(RoleGrant.configured("ADMIN")), List.copyOf(source.resolve(fallback)));

		AuthorizationRequest explicit = RbacAuthorizationAttributes
			.roleGrants(AuthorizationRequest.builder(principal, resource, action), List.of(RoleGrant.realm("ADMIN")))
			.build();
		assertEquals(List.of(RoleGrant.realm("ADMIN")), List.copyOf(source.resolve(explicit)));

		AuthorizationRequest explicitEmpty = RbacAuthorizationAttributes
			.roleGrants(AuthorizationRequest.builder(principal, resource, action), List.of())
			.build();
		assertTrue(source.resolve(explicitEmpty).isEmpty());
		assertThrows(NullPointerException.class, () -> source.resolve(null));
	}

	@Test
	void buildsValidatedEndpointRoleRules() {
		EndpointRoleRule rule = EndpointRoleRule.builder("/api/admin/**")
			.method(" get ")
			.method("POST")
			.requiredRole(RoleRequirement.realm("ADMIN"))
			.requiredRole(RoleRequirement.client("customer-api", "AUDITOR"))
			.build();

		assertEquals("/api/admin/**", rule.pathPattern());
		assertEquals(List.of("GET", "POST"), new ArrayList<>(rule.httpMethods()));
		assertEquals(Set.of(RoleRequirement.realm("ADMIN"), RoleRequirement.client("customer-api", "AUDITOR")),
				rule.requiredRoles());
		assertThrows(UnsupportedOperationException.class,
				() -> rule.requiredRoles().add(RoleRequirement.realm("OTHER")));
		assertThrows(UnsupportedOperationException.class, () -> rule.httpMethods().add("DELETE"));
		assertEquals(EndpointRoleRule.of("/api/reports", RoleRequirement.realm("VIEWER")),
				EndpointRoleRule.builder("/api/reports").requiredRole(RoleRequirement.realm("VIEWER")).build());

		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("").requiredRole(RoleRequirement.realm("ADMIN")).build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("api/admin").requiredRole(RoleRequirement.realm("ADMIN")).build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("/api/admin?x=1").requiredRole(RoleRequirement.realm("ADMIN")).build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("/api//admin").requiredRole(RoleRequirement.realm("ADMIN")).build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("/api/../admin").requiredRole(RoleRequirement.realm("ADMIN")).build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("/api/admin")
					.method("INVALID")
					.requiredRole(RoleRequirement.realm("ADMIN"))
					.build());
		assertThrows(IllegalArgumentException.class,
				() -> EndpointRoleRule.builder("/api/admin").requiredRoles(List.of()).build());
		assertThrows(NullPointerException.class, () -> EndpointRoleRule.builder("/api/admin").requiredRole(null));
		assertThrows(NullPointerException.class, () -> EndpointRoleRule.builder("/api/admin").method(null));
	}

}
