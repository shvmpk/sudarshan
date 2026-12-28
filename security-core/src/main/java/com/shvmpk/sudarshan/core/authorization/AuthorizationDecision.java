package com.shvmpk.sudarshan.core.authorization;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable authorization decision with safe, non-sensitive reason codes.
 *
 * <p>
 * Decision combination follows the framework's deny-by-default semantics: any explicit
 * {@link DecisionOutcome#DENY} wins; otherwise at least one {@link DecisionOutcome#ALLOW}
 * is required; an empty result or only {@link DecisionOutcome#ABSTAIN} decisions deny
 * with {@link #NO_EXPLICIT_ALLOW}.
 * </p>
 */
public final class AuthorizationDecision {

	/** Reason code used when no contributor explicitly allows a request. */
	public static final String NO_EXPLICIT_ALLOW = "NO_EXPLICIT_ALLOW";

	/** Suggested reason code for a contributor that is not applicable. */
	public static final String NOT_APPLICABLE = "NOT_APPLICABLE";

	/** Reason code used when a contributor throws during evaluation. */
	public static final String CONTRIBUTOR_FAILED = "CONTRIBUTOR_FAILED";

	/** Reason code used when a contributor returns a {@code null} decision. */
	public static final String CONTRIBUTOR_NULL_DECISION = "CONTRIBUTOR_NULL_DECISION";

	private final DecisionOutcome outcome;

	private final List<String> reasonCodes;

	private AuthorizationDecision(DecisionOutcome outcome, Collection<String> reasonCodes) {
		this.outcome = Objects.requireNonNull(outcome, "outcome must not be null");
		Objects.requireNonNull(reasonCodes, "reasonCodes must not be null");
		Set<String> uniqueReasons = new LinkedHashSet<>();
		for (String reasonCode : reasonCodes) {
			uniqueReasons.add(ImmutableData.requireToken(reasonCode, "reason code", 128));
		}
		if (uniqueReasons.isEmpty()) {
			throw new IllegalArgumentException("reasonCodes must contain at least one reason code");
		}
		this.reasonCodes = Collections.unmodifiableList(new ArrayList<>(uniqueReasons));
	}

	public static AuthorizationDecision allow(String reasonCode, String... additionalReasonCodes) {
		return create(DecisionOutcome.ALLOW, reasonCode, additionalReasonCodes);
	}

	public static AuthorizationDecision allow(Collection<String> reasonCodes) {
		return new AuthorizationDecision(DecisionOutcome.ALLOW, reasonCodes);
	}

	public static AuthorizationDecision deny(String reasonCode, String... additionalReasonCodes) {
		return create(DecisionOutcome.DENY, reasonCode, additionalReasonCodes);
	}

	public static AuthorizationDecision deny(Collection<String> reasonCodes) {
		return new AuthorizationDecision(DecisionOutcome.DENY, reasonCodes);
	}

	public static AuthorizationDecision abstain(String reasonCode, String... additionalReasonCodes) {
		return create(DecisionOutcome.ABSTAIN, reasonCode, additionalReasonCodes);
	}

	public static AuthorizationDecision abstain(Collection<String> reasonCodes) {
		return new AuthorizationDecision(DecisionOutcome.ABSTAIN, reasonCodes);
	}

	public static AuthorizationDecision of(DecisionOutcome outcome, Collection<String> reasonCodes) {
		return new AuthorizationDecision(outcome, reasonCodes);
	}

	/**
	 * Combines contributor decisions using fail-closed authorization semantics.
	 * @param decisions contributor decisions
	 * @return a combined decision; never {@link DecisionOutcome#ABSTAIN}
	 */
	public static AuthorizationDecision combine(Collection<AuthorizationDecision> decisions) {
		Objects.requireNonNull(decisions, "decisions must not be null");
		List<String> denyReasons = new ArrayList<>();
		List<String> allowReasons = new ArrayList<>();
		for (AuthorizationDecision decision : decisions) {
			Objects.requireNonNull(decision, "decision must not be null");
			if (decision.outcome == DecisionOutcome.DENY) {
				denyReasons.addAll(decision.reasonCodes);
			}
			else if (decision.outcome == DecisionOutcome.ALLOW) {
				allowReasons.addAll(decision.reasonCodes);
			}
		}
		if (!denyReasons.isEmpty()) {
			return deny(denyReasons);
		}
		if (!allowReasons.isEmpty()) {
			return allow(allowReasons);
		}
		return deny(NO_EXPLICIT_ALLOW);
	}

	public static AuthorizationDecision combine(AuthorizationDecision... decisions) {
		Objects.requireNonNull(decisions, "decisions must not be null");
		return combine(Arrays.asList(decisions));
	}

	private static AuthorizationDecision create(DecisionOutcome outcome, String reasonCode,
			String... additionalReasonCodes) {
		Objects.requireNonNull(reasonCode, "reasonCode must not be null");
		Objects.requireNonNull(additionalReasonCodes, "additionalReasonCodes must not be null");
		List<String> reasons = new ArrayList<>(additionalReasonCodes.length + 1);
		reasons.add(reasonCode);
		reasons.addAll(Arrays.asList(additionalReasonCodes));
		return new AuthorizationDecision(outcome, reasons);
	}

	public DecisionOutcome outcome() {
		return outcome;
	}

	public List<String> reasonCodes() {
		return reasonCodes;
	}

	public boolean isAllowed() {
		return outcome == DecisionOutcome.ALLOW;
	}

	public boolean isDenied() {
		return outcome == DecisionOutcome.DENY;
	}

	public boolean isAbstained() {
		return outcome == DecisionOutcome.ABSTAIN;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AuthorizationDecision that)) {
			return false;
		}
		return outcome == that.outcome && reasonCodes.equals(that.reasonCodes);
	}

	@Override
	public int hashCode() {
		return Objects.hash(outcome, reasonCodes);
	}

	@Override
	public String toString() {
		return "AuthorizationDecision[outcome=" + outcome + ", reasonCodes=" + reasonCodes + "]";
	}

}
