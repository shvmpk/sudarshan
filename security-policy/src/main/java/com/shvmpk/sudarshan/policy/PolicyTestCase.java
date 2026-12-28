package com.shvmpk.sudarshan.policy;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Declarative test case executed by {@link PolicySimulationService}.
 *
 * @param name human-readable test case name
 * @param request authorization request to evaluate
 * @param expectedOutcome expected decision outcome
 * @param expectedReasonCode optional expected reason code
 */
public record PolicyTestCase(String name, AuthorizationRequest request, DecisionOutcome expectedOutcome,
		Optional<String> expectedReasonCode) {

	public PolicyTestCase {
		name = ImmutableData.requireText(name, "name", 255);
		request = Objects.requireNonNull(request, "request must not be null");
		expectedOutcome = Objects.requireNonNull(expectedOutcome, "expectedOutcome must not be null");
		expectedReasonCode = ImmutableData.requireOptionalText(
				Objects.requireNonNull(expectedReasonCode, "expectedReasonCode must not be null"), "expectedReasonCode",
				128);
	}

}
