package com.shvmpk.sudarshan.core.observability;

import java.time.Duration;

/**
 * Vendor-neutral security metrics contract.
 *
 * <p>
 * Implementations must NEVER accept or emit user identifiers, tokens, secrets, IPs, or
 * unbounded values as metric labels.
 * </p>
 */
public interface SecurityMetrics {

	void recordAuthenticationSuccess(String provider);

	void recordAuthenticationFailure(String provider, String reason);

	void recordAuthorizationDenied(String reason);

	void recordPolicyEvaluation(String provider, String outcome, Duration latency);

	void recordAuditFailure(String stage);

	void recordRequestLatency(String outcome, Duration latency);

	/**
	 * Shared no-op instance when metrics are disabled.
	 */
	SecurityMetrics NOOP = new SecurityMetrics() {
		@Override
		public void recordAuthenticationSuccess(String provider) {
		}

		@Override
		public void recordAuthenticationFailure(String provider, String reason) {
		}

		@Override
		public void recordAuthorizationDenied(String reason) {
		}

		@Override
		public void recordPolicyEvaluation(String provider, String outcome, Duration latency) {
		}

		@Override
		public void recordAuditFailure(String stage) {
		}

		@Override
		public void recordRequestLatency(String outcome, Duration latency) {
		}
	};

}
