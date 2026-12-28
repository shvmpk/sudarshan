package com.shvmpk.sudarshan.policy;

import java.util.List;
import java.util.Objects;

/**
 * Aggregate report produced by {@link PolicySimulationService#testPolicy}.
 *
 * @param passed {@code true} when every test case passed
 * @param totalCount total cases executed
 * @param passedCount number of passing cases
 * @param results per-case results
 */
public record PolicyTestReport(boolean passed, int totalCount, int passedCount, List<PolicyTestCaseResult> results) {

	public PolicyTestReport {
		results = List.copyOf(Objects.requireNonNull(results, "results must not be null"));
		if (totalCount < 0 || passedCount < 0 || passedCount > totalCount || totalCount != results.size()) {
			throw new IllegalArgumentException("invalid policy test report counts");
		}
	}

}
