package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;

/**
 * Side-effect-free simulation and test harness for candidate and active policies.
 *
 * <p>
 * Candidate simulations run inside an isolated ephemeral {@link InMemoryPolicyStorage} so
 * live policy storage and caches are never mutated or polluted.
 * </p>
 */
public final class PolicySimulationService {

	private final PolicyEngine activeEngine;

	private final Clock clock;

	/**
	 * Creates a simulation service using the system UTC clock.
	 * @param activeEngine active policy engine used for live-state simulations
	 */
	public PolicySimulationService(PolicyEngine activeEngine) {
		this(activeEngine, Clock.systemUTC());
	}

	/**
	 * Creates a simulation service with an explicit clock.
	 * @param activeEngine active policy engine
	 * @param clock UTC clock for time-based conditions
	 */
	public PolicySimulationService(PolicyEngine activeEngine, Clock clock) {
		this.activeEngine = Objects.requireNonNull(activeEngine, "activeEngine must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	/**
	 * Validates and simulates a candidate policy definition against an authorization
	 * request without modifying live policies or caches.
	 * @param candidate candidate policy definition
	 * @param request authorization request
	 * @return isolated evaluation decision
	 */
	public AuthorizationDecision simulate(PolicyDefinition candidate, AuthorizationRequest request) {
		Objects.requireNonNull(candidate, "candidate must not be null");
		Objects.requireNonNull(request, "request must not be null");
		PolicySpecification.from(candidate);
		InMemoryPolicyStorage isolated = new InMemoryPolicyStorage(this.clock);
		isolated.saveVersion(candidate, true);
		return new DefaultPolicyEngine(isolated, this.clock).evaluate(request);
	}

	/**
	 * Simulates a request against the currently active policy engine.
	 * @param request authorization request
	 * @return decision from active engine
	 */
	public AuthorizationDecision simulateActive(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			AuthorizationDecision decision = this.activeEngine.evaluate(request);
			return (decision != null) ? decision
					: AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
	}

	/**
	 * Executes declarative test cases against a candidate policy in isolation.
	 * @param candidate candidate policy definition
	 * @param testCases non-empty list of test cases
	 * @return aggregate report
	 */
	public PolicyTestReport testPolicy(PolicyDefinition candidate, List<PolicyTestCase> testCases) {
		Objects.requireNonNull(candidate, "candidate must not be null");
		Objects.requireNonNull(testCases, "testCases must not be null");
		if (testCases.isEmpty()) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
					"at least one policy test case is required");
		}
		PolicySpecification.from(candidate);
		InMemoryPolicyStorage isolated = new InMemoryPolicyStorage(this.clock);
		isolated.saveVersion(candidate, true);
		DefaultPolicyEngine engine = new DefaultPolicyEngine(isolated, this.clock);
		List<PolicyTestCaseResult> results = new ArrayList<>(testCases.size());
		int passed = 0;
		for (PolicyTestCase testCase : testCases) {
			if (testCase == null) {
				throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
						"policy test case must not be null");
			}
			AuthorizationDecision actual = engine.evaluate(testCase.request());
			boolean outcomeMatches = actual.outcome() == testCase.expectedOutcome();
			boolean reasonMatches = testCase.expectedReasonCode()
				.map(expected -> actual.reasonCodes().contains(expected))
				.orElse(true);
			boolean casePassed = outcomeMatches && reasonMatches;
			if (casePassed) {
				passed++;
			}
			results.add(new PolicyTestCaseResult(testCase.name(), casePassed, testCase.expectedOutcome(), actual));
		}
		return new PolicyTestReport(passed == results.size(), results.size(), passed, results);
	}

}
