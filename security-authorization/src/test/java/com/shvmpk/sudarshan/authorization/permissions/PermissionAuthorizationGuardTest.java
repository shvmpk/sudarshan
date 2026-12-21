package com.shvmpk.sudarshan.authorization.permissions;

import java.util.List;

import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PermissionAuthorizationGuardTest {

	private static final Resource REPORT = Resource.of("report", "annual-2026");

	private static final Resource INVOICE = Resource.of("invoice", "inv-1");

	private static final Action READ = Action.of("READ");

	private static final Action APPROVE = Action.of("APPROVE");

	private static final Permission REPORT_READ = Permission.of("REPORT_READ");

	private static final Permission REPORT_EXPORT = Permission.of("REPORT_EXPORT");

	private static final Permission INVOICE_APPROVE = Permission.of("INVOICE_APPROVE");

	private static final TenantContext TENANT_A = TenantContext.of("tenant-a");

	@Test
	void authorizesAndChecksPermissionsThroughTheCentralCoordinator() {
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		registry.define(PermissionDefinition.of(REPORT_READ, REPORT, READ));
		registry.define(PermissionDefinition.of(REPORT_EXPORT, REPORT, READ));
		registry.define(PermissionDefinition.of(INVOICE_APPROVE, INVOICE, APPROVE)
			.atTenant(TENANT_A)
			.forApplication("billing-app"));
		PermissionGrantSource source = request -> List.of(REPORT_READ, INVOICE_APPROVE);
		PermissionAuthorizationContributor contributor = new PermissionAuthorizationContributor(registry,
				List.of(source));
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(contributor));
		PermissionAuthorizationGuard guard = new PermissionAuthorizationGuard(coordinator);
		AuthenticationContext principal = AuthenticationContext.builder("alice").role("ANALYST").build();

		assertTrue(guard.authorize(principal, REPORT, READ, List.of(REPORT_READ)).isAllowed());
		AuthorizationDecision denied = guard.authorize(principal, REPORT, READ, List.of(REPORT_EXPORT));
		assertTrue(denied.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIRED_MISSING), denied.reasonCodes());
		assertThrows(AccessDeniedException.class,
				() -> guard.check(principal, REPORT, READ, List.of(REPORT_EXPORT)));

		assertTrue(guard.authorize(principal, INVOICE, APPROVE, TENANT_A, "billing-app",
				List.of(INVOICE_APPROVE)).isAllowed());
		assertTrue(guard.authorize(principal, INVOICE, APPROVE, "billing-app", List.of(INVOICE_APPROVE))
			.isDenied());
		assertTrue(guard.authorize(principal, INVOICE, APPROVE, TenantContext.of("tenant-b"), "billing-app",
				List.of(INVOICE_APPROVE)).isDenied());
		assertThrows(AccessDeniedException.class,
				() -> guard.check(principal, INVOICE, APPROVE, TENANT_A, "billing-app",
						List.of(REPORT_EXPORT)));

		AuthorizationRequest.Builder requestBuilder = AuthorizationRequest.builder(principal, REPORT, READ)
			.attribute("trusted-fact", "value");
		assertTrue(guard.authorize(requestBuilder.build(), List.of(REPORT_READ)).isAllowed());
		assertFalse(guard.authorize(requestBuilder.build(), List.of(REPORT_EXPORT)).isAllowed());
		assertThrows(AccessDeniedException.class,
				() -> guard.check(requestBuilder.build(), List.of(REPORT_EXPORT)));
	}

	@Test
	void failsClosedWhenCoordinatorFailsOrReturnsNull() {
		AuthenticationContext principal = AuthenticationContext.of("alice");
		AuthorizationCoordinator throwing = request -> {
			throw new IllegalStateException("do-not-leak-coordinator-detail");
		};
		PermissionAuthorizationGuard throwingGuard = new PermissionAuthorizationGuard(throwing);
		AuthorizationDecision failed = throwingGuard.authorize(principal, REPORT, READ, List.of(REPORT_READ));
		assertTrue(failed.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_GUARD_FAILED), failed.reasonCodes());
		assertThrows(AccessDeniedException.class,
				() -> throwingGuard.check(principal, REPORT, READ, List.of(REPORT_READ)));

		AuthorizationCoordinator nullDecision = request -> null;
		PermissionAuthorizationGuard nullGuard = new PermissionAuthorizationGuard(nullDecision);
		AuthorizationDecision nullResult = nullGuard.authorize(principal, REPORT, READ, List.of(REPORT_READ));
		assertTrue(nullResult.isDenied());
		assertEquals(List.of(PermissionReasonCodes.PERMISSION_GUARD_FAILED), nullResult.reasonCodes());
		assertThrows(AccessDeniedException.class,
				() -> nullGuard.check(principal, REPORT, READ, List.of(REPORT_READ)));
	}

	@Test
	void validatesGuardInputs() {
		AuthenticationContext principal = AuthenticationContext.of("alice");
		PermissionAuthorizationGuard guard = new PermissionAuthorizationGuard(
				request -> AuthorizationDecision.abstain("NOT_APPLICABLE"));

		assertThrows(NullPointerException.class, () -> new PermissionAuthorizationGuard(null));
		assertThrows(NullPointerException.class, () -> guard.authorize(null, REPORT, READ, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, null, READ, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, REPORT, null, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class, () -> guard.authorize(principal, REPORT, READ, null));
		assertThrows(IllegalArgumentException.class, () -> guard.authorize(principal, REPORT, READ, List.of()));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, java.util.Arrays.asList((Permission) null)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, (String) null, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, (TenantContext) null, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, null, "billing-app", List.of(REPORT_READ)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(principal, REPORT, READ, TENANT_A, null, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(null, List.of(REPORT_READ)));
		assertThrows(NullPointerException.class,
				() -> guard.authorize(AuthorizationRequest.builder(principal, REPORT, READ).build(), null));
	}

}
