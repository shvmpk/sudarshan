package com.shvmpk.sudarshan.core.authorization;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Framework-default {@link AuthorizationCoordinator} that evaluates every registered
 * {@link AuthorizationContributor} and combines the results using deny-by-default
 * semantics.
 *
 * <p>
 * All contributors are invoked so independent requirements are ANDed. Any explicit
 * {@link DecisionOutcome#DENY} wins; otherwise at least one explicit
 * {@link DecisionOutcome#ALLOW} is required. No contributors, all abstentions, a
 * {@code null} decision, or a contributor exception deny the request. Contributor failure
 * details are never included in reason codes so decisions remain safe for logs and audit
 * events.
 * </p>
 */
public final class DefaultAuthorizationCoordinator implements AuthorizationCoordinator {

	private final List<AuthorizationContributor> contributors;

	/**
	 * Creates a coordinator over the supplied contributor beans.
	 * @param contributors registered contributors; may be empty
	 */
	public DefaultAuthorizationCoordinator(Collection<? extends AuthorizationContributor> contributors) {
		Objects.requireNonNull(contributors, "contributors must not be null");
		List<AuthorizationContributor> copy = new ArrayList<>(contributors.size());
		for (AuthorizationContributor contributor : contributors) {
			copy.add(Objects.requireNonNull(contributor, "contributor must not be null"));
		}
		this.contributors = List.copyOf(copy);
	}

	/**
	 * Returns the immutable contributors evaluated by this coordinator.
	 * @return contributors in evaluation order
	 */
	public List<AuthorizationContributor> contributors() {
		return contributors;
	}

	@Override
	public AuthorizationDecision authorize(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		List<AuthorizationDecision> decisions = new ArrayList<>(contributors.size());
		for (AuthorizationContributor contributor : contributors) {
			decisions.add(evaluateSafely(contributor, request));
		}
		return AuthorizationDecision.combine(decisions);
	}

	private static AuthorizationDecision evaluateSafely(AuthorizationContributor contributor,
			AuthorizationRequest request) {
		try {
			AuthorizationDecision decision = contributor.evaluate(request);
			if (decision == null) {
				return AuthorizationDecision.deny(AuthorizationDecision.CONTRIBUTOR_NULL_DECISION);
			}
			return decision;
		}
		catch (Exception failure) {
			return AuthorizationDecision.deny(AuthorizationDecision.CONTRIBUTOR_FAILED);
		}
	}

}
