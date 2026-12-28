package com.shvmpk.sudarshan.policy;

import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Result of executing one {@link PolicyTestCase}.
 *
 * @param name test case name
 * @param passed whether actual matched expected
 * @param expectedOutcome expected outcome
 * @param actualDecision actual evaluated decision
 */
public record PolicyTestCaseResult(String name, boolean passed, DecisionOutcome expectedOutcome,
		AuthorizationDecision actualDecision) {

	public PolicyTestCaseResult {
		name = ImmutableData.requireText(name, "name", 255);
		expectedOutcome = Objects.requireNonNull(expectedOutcome, "expectedOutcome must not be null");
		actualDecision = Objects.requireNonNull(actualDecision, "actualDecision must not be null");
	}

}
