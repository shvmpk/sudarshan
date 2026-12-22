package com.shvmpk.sudarshan.authorization.ownership;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies ownership request attributes and fail-closed ownership contributor
 * behavior through the ownership SPI.
 */
class OwnershipAuthorizationContributorTest {

	private static final AuthenticationContext ALICE = AuthenticationContext.of("alice");

	private static final Resource DOCUMENT = Resource.of("document", "doc-42");

	private static final Action DELETE = Action.of("DELETE");

	@Test
	void evaluatesOwnershipThroughConfiguredResolverAndDelegateRequest() {
		AtomicReference<AuthorizationRequest> captured = new AtomicReference<>();
		OwnershipAuthorizationContributor owner = new OwnershipAuthorizationContributor(request -> {
			captured.set(request);
			return true;
		});
		OwnershipAuthorizationContributor nonOwner = new OwnershipAuthorizationContributor(request -> false);
		AuthorizationRequest request = ownershipRequest();

		AuthorizationDecision allowed = owner.evaluate(request);
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_SATISFIED), allowed.reasonCodes());
		assertEquals(request, captured.get());

		AuthorizationDecision denied = nonOwner.evaluate(request);
		assertTrue(denied.isDenied());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_REQUIRED_MISSING), denied.reasonCodes());
	}

	@Test
	void abstainsWhenOwnershipIsNotRequired() {
		OwnershipAuthorizationContributor contributor = new OwnershipAuthorizationContributor(
				request -> true);
		AuthorizationRequest request = AuthorizationRequest.builder(ALICE, DOCUMENT, DELETE).build();

		assertFalse(OwnershipAuthorizationAttributes.requiresOwnership(request));
		AuthorizationDecision decision = contributor.evaluate(request);
		assertTrue(decision.isAbstained());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_REQUIREMENT_NOT_APPLICABLE),
				decision.reasonCodes());
	}

	@Test
	void failsClosedWithoutResolverOnResolverFailureAndOnInvalidAttributes() {
		AuthorizationRequest request = ownershipRequest();
		OwnershipAuthorizationContributor unavailable = new OwnershipAuthorizationContributor();
		AuthorizationDecision noResolver = unavailable.evaluate(request);
		assertTrue(noResolver.isDenied());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_UNAVAILABLE), noResolver.reasonCodes());

		OwnershipAuthorizationContributor failing = new OwnershipAuthorizationContributor(candidate -> {
			throw new IllegalStateException("resolver-secret-detail");
		});
		AuthorizationDecision failed = failing.evaluate(request);
		assertTrue(failed.isDenied());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_EVALUATION_FAILED), failed.reasonCodes());
		assertFalse(failed.reasonCodes().contains("resolver-secret-detail"));

		AuthorizationRequest malformed = AuthorizationRequest.builder(ALICE, DOCUMENT, DELETE)
			.attribute(OwnershipAuthorizationAttributes.REQUIRE_OWNERSHIP, "not-a-boolean")
			.build();
		AuthorizationDecision invalid = new OwnershipAuthorizationContributor(candidate -> true)
			.evaluate(malformed);
		assertTrue(invalid.isDenied());
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_EVALUATION_FAILED), invalid.reasonCodes());

		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(failing));
		assertEquals(List.of(OwnershipReasonCodes.OWNERSHIP_EVALUATION_FAILED),
				coordinator.authorize(request).reasonCodes());
	}

	@Test
	void implementationValidatesAndComposesWithDenyByDefaultCoordinator() {
		assertThrows(NullPointerException.class, () -> new OwnershipAuthorizationContributor(null));
		assertThrows(NullPointerException.class, () -> new OwnershipAuthorizationContributor().evaluate(null));
		assertThrows(NullPointerException.class, () -> OwnershipAuthorizationAttributes.requiredOwnership(null));
		assertThrows(NullPointerException.class, () -> OwnershipAuthorizationAttributes.requiresOwnership(null));
		assertFalse(OwnershipAuthorizationAttributes.requiresOwnership(
				AuthorizationRequest.builder(ALICE, DOCUMENT, DELETE).build()));
		assertTrue(OwnershipAuthorizationAttributes.requiresOwnership(ownershipRequest()));

		DefaultAuthorizationCoordinator ownerCoordinator = new DefaultAuthorizationCoordinator(
				List.of(new OwnershipAuthorizationContributor(candidate -> true)));
		assertTrue(ownerCoordinator.authorize(ownershipRequest()).isAllowed());

		DefaultAuthorizationCoordinator abstainingCoordinator = new DefaultAuthorizationCoordinator(
				List.of(new OwnershipAuthorizationContributor(candidate -> true)));
		AuthorizationDecision noRequirement = abstainingCoordinator
			.authorize(AuthorizationRequest.builder(ALICE, DOCUMENT, DELETE).build());
		assertTrue(noRequirement.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noRequirement.reasonCodes());
	}

	private static AuthorizationRequest ownershipRequest() {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(ALICE, DOCUMENT, DELETE);
		OwnershipAuthorizationAttributes.requiredOwnership(builder);
		return builder.build();
	}

}
