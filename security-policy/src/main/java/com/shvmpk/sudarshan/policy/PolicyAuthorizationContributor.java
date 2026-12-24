package com.shvmpk.sudarshan.policy;

import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;

/**
 * Authorization contributor delegating policy evaluation to the configured
 * {@link PolicyEngine}.
 *
 * <p>Engine errors, missing engines, and {@code null} decisions fail closed as
 * explicit denials with safe reason codes so policy failures never abstain
 * into an allow. Valid {@code ALLOW}, {@code DENY}, and {@code ABSTAIN}
 * decisions propagate unchanged.</p>
 */
public final class PolicyAuthorizationContributor implements AuthorizationContributor {

	private final PolicyEngine engine;

	/**
	 * Creates a fail-closed contributor with no configured engine.
	 */
	public PolicyAuthorizationContributor() {
		this.engine = null;
	}

	/**
	 * Creates a contributor backed by the supplied engine.
	 *
	 * @param engine policy engine
	 */
	public PolicyAuthorizationContributor(PolicyEngine engine) {
		this.engine = Objects.requireNonNull(engine, "engine must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		if (this.engine == null) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE);
		}
		try {
			AuthorizationDecision decision = this.engine.evaluate(request);
			if (decision == null) {
				return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
			}
			return decision;
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
	}

}
