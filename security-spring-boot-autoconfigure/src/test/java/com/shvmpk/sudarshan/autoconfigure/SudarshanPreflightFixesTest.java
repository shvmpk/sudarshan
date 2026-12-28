package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.shvmpk.sudarshan.audit.AuditExportService;
import com.shvmpk.sudarshan.audit.InMemoryAuditStore;
import com.shvmpk.sudarshan.authentication.jwt.JwtAttributeConverter;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationOperation;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.PlatformAdministrationAuthorizer;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationOperation;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.multitenancy.isolation.SharedSchemaTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;
import com.shvmpk.sudarshan.multitenancy.persistence.InMemoryTenantRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for pre-flight E2E fixes: automatic tenant claim allowlisting and opt-in
 * platform-wide administrative scope.
 */
class SudarshanPreflightFixesTest {

	private static SudarshanJwtAuthenticationToken auth(String subject, String role) {
		Jwt jwt = Jwt.withTokenValue("tok")
			.header("alg", "RS256")
			.subject(subject)
			.claim("tenant_id", "tenant-a")
			.build();
		AuthenticationContext ctx = AuthenticationContext.builder(subject)
			.roles(List.of(role))
			.attributes(Map.of("tenant_id", "tenant-a"))
			.build();
		return new SudarshanJwtAuthenticationToken(jwt, List.of(), ctx);
	}

	@Test
	void keycloakAttributeConverterIncludesConfiguredTenantClaimOnlyWhenMultitenancyEnabled() {
		DefaultListableBeanFactory disabledFactory = new DefaultListableBeanFactory();
		MultitenancyProperties disabled = new MultitenancyProperties();
		disabled.setEnabled(false);
		disabled.setClaimName("custom_tenant");
		disabledFactory.registerSingleton("multitenancyProperties", disabled);

		Jwt jwt = Jwt.withTokenValue("tok")
			.header("alg", "RS256")
			.subject("u1")
			.claim("acr", "urn:mfa:loa2")
			.claim("custom_tenant", "tenant-a")
			.claim("unlisted", "secret")
			.build();

		SudarshanJwtAutoConfiguration autoConfig = new SudarshanJwtAutoConfiguration();
		JwtAttributeConverter disabledConverter = autoConfig
			.keycloakAttributeConverter(disabledFactory.getBeanProvider(MultitenancyProperties.class));
		Map<String, Object> disabledAttrs = disabledConverter.convert(jwt);
		assertEquals("urn:mfa:loa2", disabledAttrs.get("acr"));
		assertFalse(disabledAttrs.containsKey("custom_tenant"));
		assertFalse(disabledAttrs.containsKey("unlisted"));

		DefaultListableBeanFactory enabledFactory = new DefaultListableBeanFactory();
		MultitenancyProperties enabled = new MultitenancyProperties();
		enabled.setEnabled(true);
		enabled.setClaimName("custom_tenant");
		enabledFactory.registerSingleton("multitenancyProperties", enabled);

		JwtAttributeConverter enabledConverter = autoConfig
			.keycloakAttributeConverter(enabledFactory.getBeanProvider(MultitenancyProperties.class));
		Map<String, Object> enabledAttrs = enabledConverter.convert(jwt);
		assertEquals("tenant-a", enabledAttrs.get("custom_tenant"));
		assertFalse(enabledAttrs.containsKey("unlisted"));
	}

	@Test
	void tenantExecutorDeniesPlatformWideByDefaultAndAllowsConfiguredPlatformAdmin() {
		TenantLifecycleService lifecycle = new TenantLifecycleService(new InMemoryTenantRepository(),
				new SharedSchemaTenantIsolationStrategy(), java.time.Clock.systemUTC());
		AuthorizationCoordinator allowAll = req -> AuthorizationDecision.allow("TEST_ALLOW");
		TenantContextAccessor tenantA = () -> Optional.of(TenantContext.of("tenant-a"));
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/admin/tenants");

		TenantAdministrationExecutor defaultExecutor = new TenantAdministrationExecutor(
				lifecycle, allowAll, op -> TenantAdministrationPermissionRequirement.of(Resource.of("tenant"),
						Action.of("admin"), Permission.of("TENANT_ADMIN")),
				new com.shvmpk.sudarshan.core.audit.AuditPublisher() {
					@Override
					public void publish(AuditEvent event) {
					}
				}, tenantA);

		SudarshanException denied = assertThrows(SudarshanException.class,
				() -> defaultExecutor.execute(TenantAdministrationOperation.TENANT_LIST, auth("u1", "PLATFORM_ADMIN"),
						request, null, true, lifecycle::listAll));
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, denied.errorCode());

		PlatformAdministrationAuthorizer authorizer = p -> p.roles().contains("PLATFORM_ADMIN");
		TenantAdministrationExecutor platformExecutor = new TenantAdministrationExecutor(lifecycle, allowAll,
				op -> TenantAdministrationPermissionRequirement.of(Resource.of("tenant"), Action.of("admin"),
						Permission.of("TENANT_ADMIN")),
				event -> {
				}, tenantA, authorizer);

		assertTrue(platformExecutor
			.execute(TenantAdministrationOperation.TENANT_LIST, auth("u1", "PLATFORM_ADMIN"), request, null, true,
					lifecycle::listAll)
			.isEmpty());

		SudarshanException tenantAdminDenied = assertThrows(SudarshanException.class,
				() -> platformExecutor.execute(TenantAdministrationOperation.TENANT_LIST, auth("u2", "TENANT_ADMIN"),
						request, null, true, lifecycle::listAll));
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, tenantAdminDenied.errorCode());
	}

	@Test
	void auditExecutorDeniesPlatformWideByDefaultAndAllowsConfiguredPlatformAdmin() {
		InMemoryAuditStore store = new InMemoryAuditStore();
		AuditExportService exportService = new AuditExportService(store);
		AuthorizationCoordinator allowAll = req -> AuthorizationDecision.allow("TEST_ALLOW");
		TenantContextAccessor tenantA = () -> Optional.of(TenantContext.of("tenant-a"));
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin/audit/verify");

		AuditAdministrationExecutor defaultExecutor = new AuditAdministrationExecutor(store, exportService, null,
				allowAll, op -> AuditAdministrationPermissionRequirement.of(Resource.of("audit"), Action.of("admin"),
						Permission.of("AUDIT_ADMIN")),
				event -> {
				}, tenantA);

		SudarshanException denied = assertThrows(SudarshanException.class,
				() -> defaultExecutor.execute(AuditAdministrationOperation.AUDIT_VERIFY, auth("u1", "PLATFORM_ADMIN"),
						request, Optional.empty(), true, defaultExecutor::verifyChain));
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, denied.errorCode());

		AuditAdministrationExecutor platformExecutor = new AuditAdministrationExecutor(store, exportService, null,
				allowAll, op -> AuditAdministrationPermissionRequirement.of(Resource.of("audit"), Action.of("admin"),
						Permission.of("AUDIT_ADMIN")),
				event -> {
				}, tenantA, p -> p.roles().contains("PLATFORM_ADMIN"));

		assertTrue(platformExecutor
			.execute(AuditAdministrationOperation.AUDIT_VERIFY, auth("u1", "PLATFORM_ADMIN"), request, Optional.empty(),
					true, platformExecutor::verifyChain)
			.intact());
	}

}
