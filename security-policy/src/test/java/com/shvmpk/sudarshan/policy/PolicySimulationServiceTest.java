package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PolicySimulationServiceTest {

	private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");

	private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

	@Test
	void simulateCandidateDoesNotMutateLiveStorageOrCache() {
		InMemoryPolicyStorage liveStorage = new InMemoryPolicyStorage(this.clock);
		DefaultPolicyEngine liveEngine = new DefaultPolicyEngine(liveStorage, this.clock);
		PolicySimulationService service = new PolicySimulationService(liveEngine, this.clock);

		PolicyDefinition candidate = policy("sim-only", PolicyEffect.ALLOW, "report:export");
		AuthorizationRequest req = request("report:export");

		AuthorizationDecision simulated = service.simulate(candidate, req);
		assertTrue(simulated.isAllowed());
		assertTrue(liveStorage.findHistory("sim-only").isEmpty());
		assertEquals(DecisionOutcome.ABSTAIN, service.simulateActive(req).outcome());
	}

	@Test
	void simulateActiveFailsClosedWhenEngineThrowsOrReturnsNull() {
		PolicySimulationService throwing = new PolicySimulationService(r -> {
			throw new IllegalStateException("boom");
		}, this.clock);
		AuthorizationDecision d1 = throwing.simulateActive(request("report:read"));
		assertTrue(d1.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_EVALUATION_FAILED), d1.reasonCodes());

		PolicySimulationService nullReturning = new PolicySimulationService(r -> null, this.clock);
		assertTrue(nullReturning.simulateActive(request("report:read")).isDenied());
	}

	@Test
	void testPolicyReportsPassAndFailCasesAccurately() {
		PolicySimulationService service = new PolicySimulationService(
				new DefaultPolicyEngine(new InMemoryPolicyStorage(this.clock), this.clock), this.clock);
		PolicyDefinition candidate = policy("invoice-rule", PolicyEffect.ALLOW, "invoice:approve");

		PolicyTestReport passing = service.testPolicy(candidate,
				List.of(new PolicyTestCase("matches", request("invoice:approve"), DecisionOutcome.ALLOW,
						Optional.of(PolicyReasonCodes.POLICY_ALLOWED)),
						new PolicyTestCase("unmatched", request("invoice:delete"), DecisionOutcome.ABSTAIN,
								Optional.of(PolicyReasonCodes.POLICY_NOT_APPLICABLE))));
		assertTrue(passing.passed());
		assertEquals(2, passing.totalCount());
		assertEquals(2, passing.passedCount());

		PolicyTestReport failing = service.testPolicy(candidate, List.of(new PolicyTestCase("wrong-expectation",
				request("invoice:approve"), DecisionOutcome.DENY, Optional.empty())));
		assertFalse(failing.passed());
		assertEquals(0, failing.passedCount());
		assertEquals(1, failing.totalCount());
	}

	@Test
	void testPolicyRejectsEmptyCasesAndMalformedDefinitions() {
		PolicySimulationService service = new PolicySimulationService(
				new DefaultPolicyEngine(new InMemoryPolicyStorage(this.clock), this.clock), this.clock);
		PolicyDefinition invalid = new PolicyDefinition("bad", "Bad", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				java.util.Map.of("rules", List.of()));
		assertThrows(PolicyValidationException.class, () -> service.simulate(invalid, request("x:y")));
		assertThrows(PolicyValidationException.class,
				() -> service.testPolicy(policy("ok", PolicyEffect.ALLOW, "x:y"), List.of()));
	}

	private static PolicyDefinition policy(String id, PolicyEffect effect, String permission) {
		PolicyRule rule = PolicyRule.builder().permission(permission).build();
		return new PolicyDefinition(id, "Policy " + id, PolicyScope.global(), 10, effect,
				PolicySpecification.of(List.of(rule)).toMap());
	}

	private static AuthorizationRequest request(String permission) {
		return AuthorizationRequest
			.builder(AuthenticationContext.of("alice"), Resource.of("doc", "1"), Action.of("EXECUTE"))
			.requiredPermissions(List.of(Permission.of(permission)))
			.build();
	}

}
