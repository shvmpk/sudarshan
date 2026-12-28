package com.shvmpk.sudarshan.keycloak.mfa;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

/**
 * Evaluates configured {@link MfaPolicyRule}s against trusted Keycloak token claims and
 * emits RFC 9470 step-up challenge details when MFA or fresh authentication is missing.
 */
public final class MfaPolicyEvaluator {

	private final List<MfaPolicyRule> rules;

	private final Clock clock;

	public MfaPolicyEvaluator(Collection<MfaPolicyRule> rules) {
		this(rules, Clock.systemUTC());
	}

	public MfaPolicyEvaluator(Collection<MfaPolicyRule> rules, Clock clock) {
		Objects.requireNonNull(rules, "rules must not be null");
		this.rules = List.copyOf(rules);
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public MfaEvaluationResult evaluate(AuthenticationContext principal, MfaClaimEvidence evidence,
			Optional<String> tenantId, Optional<String> applicationId, Optional<String> requestContext) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(evidence, "evidence must not be null");
		List<MfaPolicyRule> matched = new ArrayList<>();
		for (MfaPolicyRule rule : this.rules) {
			if (matches(rule, principal, tenantId, applicationId, requestContext)) {
				matched.add(rule);
			}
		}
		if (matched.isEmpty()) {
			return MfaEvaluationResult.notRequired();
		}
		Set<String> requiredAcr = new LinkedHashSet<>();
		Set<String> requiredAmr = new LinkedHashSet<>();
		Duration strictestMaxAge = null;
		Instant now = this.clock.instant();
		boolean satisfied = true;

		for (MfaPolicyRule rule : matched) {
			if (!rule.requiredAcrValues().isEmpty()) {
				requiredAcr.addAll(rule.requiredAcrValues());
				if (evidence.acr().isEmpty() || !rule.requiredAcrValues().contains(evidence.acr().get())) {
					satisfied = false;
				}
			}
			if (!rule.requiredAmrValues().isEmpty()) {
				requiredAmr.addAll(rule.requiredAmrValues());
				if (!evidence.amr().containsAll(rule.requiredAmrValues())) {
					satisfied = false;
				}
			}
			if (rule.maxAuthAge().isPresent()) {
				Duration age = rule.maxAuthAge().get();
				if (strictestMaxAge == null || age.compareTo(strictestMaxAge) < 0) {
					strictestMaxAge = age;
				}
				if (evidence.authTime().isEmpty() || Duration.between(evidence.authTime().get(), now).compareTo(age) > 0
						|| evidence.authTime().get().isAfter(now.plusSeconds(30))) {
					satisfied = false;
				}
			}
		}
		if (satisfied) {
			return MfaEvaluationResult.mfaSatisfied();
		}
		return MfaEvaluationResult.stepUpRequired(requiredAcr, requiredAmr, Optional.ofNullable(strictestMaxAge));
	}

	private static boolean matches(MfaPolicyRule rule, AuthenticationContext principal, Optional<String> tenantId,
			Optional<String> applicationId, Optional<String> requestContext) {
		if (rule.tenantId().isPresent() && !rule.tenantId().equals(tenantId)) {
			return false;
		}
		if (rule.applicationId().isPresent() && !rule.applicationId().equals(applicationId)) {
			return false;
		}
		if (rule.userId().isPresent() && !rule.userId().get().equals(principal.subject())) {
			return false;
		}
		if (rule.group().isPresent() && !principal.groups().contains(rule.group().get())) {
			return false;
		}
		if (rule.role().isPresent() && !principal.roles().contains(rule.role().get())) {
			return false;
		}
		if (rule.contextPrefix().isPresent()) {
			if (requestContext.isEmpty() || !requestContext.get().startsWith(rule.contextPrefix().get())) {
				return false;
			}
		}
		return true;
	}

	public record MfaEvaluationResult(boolean required, boolean satisfied, Set<String> requiredAcrValues,
			Set<String> requiredAmrValues, Optional<Duration> maxAuthAge) {

		public static MfaEvaluationResult notRequired() {
			return new MfaEvaluationResult(false, true, Set.of(), Set.of(), Optional.empty());
		}

		public static MfaEvaluationResult mfaSatisfied() {
			return new MfaEvaluationResult(true, true, Set.of(), Set.of(), Optional.empty());
		}

		public static MfaEvaluationResult stepUpRequired(Set<String> acr, Set<String> amr,
				Optional<Duration> maxAuthAge) {
			return new MfaEvaluationResult(true, false, Set.copyOf(acr), Set.copyOf(amr), maxAuthAge);
		}

		/**
		 * Builds a standards-compliant RFC 9470 step-up challenge header value suitable
		 * for {@code WWW-Authenticate}.
		 */
		public String toWwwAuthenticateChallenge() {
			StringBuilder header = new StringBuilder("Bearer error=\"insufficient_user_authentication\"");
			if (!this.requiredAcrValues.isEmpty()) {
				header.append(", acr_values=\"").append(String.join(" ", this.requiredAcrValues)).append('"');
			}
			this.maxAuthAge.ifPresent(d -> header.append(", max_age=").append(d.toSeconds()));
			return header.toString();
		}

	}

}
