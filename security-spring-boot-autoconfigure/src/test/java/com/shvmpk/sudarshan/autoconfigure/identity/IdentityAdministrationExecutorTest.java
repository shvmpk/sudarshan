package com.shvmpk.sudarshan.autoconfigure.identity;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationOperation;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Verifies fail-closed authorization, validation, and audit behavior of the
 * identity administration executor independently of the web layer.
 */
class IdentityAdministrationExecutorTest {

	private static final IdentityAdministrationOperation OPERATION = IdentityAdministrationOperation.USER_SEARCH;

	private static final IdentityManagementClient CLIENT = mock(IdentityManagementClient.class);

	private static final AuthenticationContext PRINCIPAL = AuthenticationContext.of("admin-subject");

	private static final SudarshanJwtAuthenticationToken AUTHENTICATION = authentication();

	private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin/identity/users");

	private final List<AuditEvent> events = new ArrayList<>();

	private final AuditPublisher publisher = this.events::add;

	private final DefaultAuthorizationCoordinator allowingCoordinator = new DefaultAuthorizationCoordinator(
			List.of(authorizationRequest -> AuthorizationDecision.allow("allowed")));

	private static final IdentityAdministrationPermissionResolver RESOLVER = operation -> IdentityAdministrationPermissionRequirement
		.of(Resource.of("identity-administration"), Action.of("MANAGE"), Permission.of("IDENTITY_ADMIN"));

	@Test
	void rejectsMissingOrInvalidAuthorizationCollaboratorsAndAuditsDenial() {
		AtomicBoolean invoked = new AtomicBoolean();
		IdentityAdministrationExecutor noCoordinator = new IdentityAdministrationExecutor(CLIENT, null, RESOLVER,
				this.publisher);
		assertError(SecurityErrorCode.FORBIDDEN,
				() -> noCoordinator.execute(OPERATION, AUTHENTICATION, this.request, null, () -> {
					invoked.set(true);
					return "never";
				}));
		assertTrue(!invoked.get());
		assertEquals(AuditOutcome.DENIED, this.events.get(0).outcome());

		this.events.clear();
		IdentityAdministrationExecutor noResolver = new IdentityAdministrationExecutor(CLIENT,
				this.allowingCoordinator, null, this.publisher);
		assertError(SecurityErrorCode.FORBIDDEN,
				() -> noResolver.execute(OPERATION, AUTHENTICATION, this.request, null, () -> "never"));

		this.events.clear();
		IdentityAdministrationPermissionResolver nullResolver = operation -> null;
		IdentityAdministrationExecutor nullRequirement = new IdentityAdministrationExecutor(CLIENT,
				this.allowingCoordinator, nullResolver, this.publisher);
		assertError(SecurityErrorCode.FORBIDDEN,
				() -> nullRequirement.execute(OPERATION, AUTHENTICATION, this.request, null, () -> "never"));

		this.events.clear();
		IdentityAdministrationPermissionResolver failingResolver = operation -> {
			throw new IllegalStateException("resolver-secret");
		};
		IdentityAdministrationExecutor failing = new IdentityAdministrationExecutor(CLIENT, this.allowingCoordinator,
				failingResolver, this.publisher);
		assertError(SecurityErrorCode.FORBIDDEN,
				() -> failing.execute(OPERATION, AUTHENTICATION, this.request, null, () -> "never"));
		assertEquals(AuditOutcome.DENIED, this.events.get(0).outcome());
	}

	@Test
	void requiresTrustedAuthenticatedPrincipal() {
		IdentityAdministrationExecutor executor = new IdentityAdministrationExecutor(CLIENT, this.allowingCoordinator,
				RESOLVER, this.publisher);
		assertError(SecurityErrorCode.AUTHENTICATION_REQUIRED,
				() -> executor.execute(OPERATION, null, this.request, null, () -> "never"));
	}

	@Test
	void failsClosedWhenAuditPublisherIsAbsentOrFailsForAdministrativeWrite() {
		IdentityAdministrationExecutor missingPublisher = new IdentityAdministrationExecutor(CLIENT,
				this.allowingCoordinator, RESOLVER, null);
		AtomicBoolean invoked = new AtomicBoolean();
		assertError(SecurityErrorCode.AUDIT_FAILURE,
				() -> missingPublisher.execute(OPERATION, AUTHENTICATION, this.request, null, () -> {
					invoked.set(true);
					return "never";
				}));
		assertTrue(!invoked.get());

		AuditPublisher failingPublisher = event -> {
			throw new IllegalStateException("audit-secret");
		};
		IdentityAdministrationExecutor failing = new IdentityAdministrationExecutor(CLIENT, this.allowingCoordinator,
				RESOLVER, failingPublisher);
		assertError(SecurityErrorCode.AUDIT_FAILURE,
				() -> failing.execute(OPERATION, AUTHENTICATION, this.request, null, () -> "ok"));
	}

	@Test
	void publishesSuccessAndFailureAuditEventsWithSafeFields() {
		IdentityAdministrationExecutor executor = new IdentityAdministrationExecutor(CLIENT, this.allowingCoordinator,
				RESOLVER, this.publisher);
		assertEquals("result", executor.execute(OPERATION, AUTHENTICATION, this.request, "target-1", () -> "result"));
		AuditEvent success = this.events.get(0);
		assertEquals(AuditOutcome.SUCCESS, success.outcome());
		assertEquals("target-1", success.target().orElseThrow());
		assertEquals("admin-subject", success.actorId().orElseThrow());
		assertEquals(Optional.of("USER_SEARCH"), Optional.ofNullable(success.metadata().get("operation")));

		this.events.clear();
		assertError(SecurityErrorCode.NOT_FOUND,
				() -> executor.execute(OPERATION, AUTHENTICATION, this.request, "target-1", () -> {
					throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
				}));
		assertEquals(AuditOutcome.FAILURE, this.events.get(0).outcome());

		this.events.clear();
		assertError(SecurityErrorCode.VALIDATION_FAILED,
				() -> executor.execute(OPERATION, AUTHENTICATION, this.request, "target-1", () -> {
					throw new IllegalArgumentException("raw-validation-secret");
				}));
		assertEquals(AuditOutcome.FAILURE, this.events.get(0).outcome());

		this.events.clear();
		assertError(SecurityErrorCode.INTERNAL_ERROR,
				() -> executor.execute(OPERATION, AUTHENTICATION, this.request, "target-1", () -> {
					throw new IllegalStateException("raw-internal-secret");
				}));
		assertEquals(AuditOutcome.ERROR, this.events.get(0).outcome());

		this.events.clear();
		assertError(SecurityErrorCode.INTERNAL_ERROR,
				() -> executor.execute(OPERATION, AUTHENTICATION, this.request, "target-1", () -> {
					throw new NullPointerException("raw-null-secret");
				}));
		assertEquals(AuditOutcome.ERROR, this.events.get(0).outcome());
	}

	private static SudarshanJwtAuthenticationToken authentication() {
		Jwt jwt = Jwt.withTokenValue("test-token")
			.header("alg", "RS256")
			.subject(PRINCIPAL.subject())
			.build();
		return new SudarshanJwtAuthenticationToken(jwt, List.of(), PRINCIPAL);
	}

	private static void assertError(SecurityErrorCode expected, Runnable action) {
		SudarshanException exception = assertThrows(SudarshanException.class, action::run);
		assertEquals(expected, exception.errorCode());
	}

}
