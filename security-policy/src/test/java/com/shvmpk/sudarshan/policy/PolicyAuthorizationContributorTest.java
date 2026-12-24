package com.shvmpk.sudarshan.policy;

import java.util.List;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies PolicyEngine pluggability, decision propagation, fail-closed error
 * handling, and deny-by-default composition.
 */
class PolicyAuthorizationContributorTest {

	private final AuthorizationRequest request = PolicyFixtures.request(AuthenticationContext.of("alice"),
			"report", "read", Permission.of("report:read"));

	@Test
	void delegatesToPluggableEngineAndPreservesDecisions() {
		PolicyEngine allowEngine = candidate -> AuthorizationDecision.allow("CUSTOM_ALLOW");
		assertEquals(AuthorizationDecision.allow("CUSTOM_ALLOW"),
				new PolicyAuthorizationContributor(allowEngine).evaluate(this.request));

		PolicyEngine denyEngine = candidate -> AuthorizationDecision.deny("CUSTOM_DENY");
		assertEquals(AuthorizationDecision.deny("CUSTOM_DENY"),
				new PolicyAuthorizationContributor(denyEngine).evaluate(this.request));

		PolicyEngine abstainEngine = candidate -> AuthorizationDecision.abstain("CUSTOM_NOT_APPLICABLE");
		assertEquals(AuthorizationDecision.abstain("CUSTOM_NOT_APPLICABLE"),
				new PolicyAuthorizationContributor(abstainEngine).evaluate(this.request));

		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(new PolicyAuthorizationContributor(allowEngine)));
		assertTrue(coordinator.authorize(this.request).isAllowed());
	}

	@Test
	void missingNullAndThrowingEnginesDenyFailClosed() {
		AuthorizationDecision unavailable = new PolicyAuthorizationContributor().evaluate(this.request);
		assertTrue(unavailable.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), unavailable.reasonCodes());

		PolicyEngine nullDecision = candidate -> null;
		AuthorizationDecision nullResult = new PolicyAuthorizationContributor(nullDecision).evaluate(
				this.request);
		assertTrue(nullResult.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_EVALUATION_FAILED), nullResult.reasonCodes());

		PolicyEngine failing = candidate -> {
			throw new IllegalStateException("secret-token-value");
		};
		AuthorizationDecision failed = new PolicyAuthorizationContributor(failing).evaluate(this.request);
		assertTrue(failed.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_EVALUATION_FAILED), failed.reasonCodes());
		assertTrue(failed.reasonCodes().stream().noneMatch(reason -> reason.contains("secret")));

		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(new PolicyAuthorizationContributor(failing)));
		AuthorizationDecision combined = coordinator.authorize(this.request);
		assertTrue(combined.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_EVALUATION_FAILED), combined.reasonCodes());
	}

	@Test
	void validatesArguments() {
		assertThrows(NullPointerException.class, () -> new PolicyAuthorizationContributor(null));
		assertThrows(NullPointerException.class, () -> new PolicyAuthorizationContributor().evaluate(null));
		PolicyEngine engine = candidate -> AuthorizationDecision.allow("CUSTOM_ALLOW");
		PolicyAuthorizationContributor contributor = new PolicyAuthorizationContributor(engine);
		assertEquals(AuthorizationDecision.allow("CUSTOM_ALLOW"), contributor.evaluate(this.request));
	}

}
