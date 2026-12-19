package com.shvmpk.sudarshan.autoconfigure.diagnostics;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Reports sanitized Sudarshan startup configuration failures.
 */
public class SudarshanConfigurationFailureAnalyzer
		extends AbstractFailureAnalyzer<SudarshanConfigurationException> {

	@Override
	protected FailureAnalysis analyze(Throwable rootFailure, SudarshanConfigurationException cause) {
		String description = "Sudarshan security configuration is invalid and startup was aborted:"
				+ System.lineSeparator() + "    - "
				+ String.join(System.lineSeparator() + "    - ", cause.getMessages());
		String action = "Update the enterprise.security settings listed above using the documented property "
				+ "names and supported values in docs/Configuration-Reference.md, or disable the optional "
				+ "feature that requires the missing module or bean. Rejected values and secrets are "
				+ "intentionally not repeated in this report.";
		return new FailureAnalysis(description, action, cause);
	}

}
