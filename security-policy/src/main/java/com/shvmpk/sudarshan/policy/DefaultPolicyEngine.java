package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

/**
 * Framework-provided centralized {@link PolicyEngine}.
 *
 * <p>Applies all active policies inherited from global, tenant, application,
 * and tenant+application scopes. Among matching policies, precedence is higher
 * priority first and more specific scope second; when multiple matching
 * policies share the top precedence, an explicit DENY wins. No matching policy
 * abstains with {@link PolicyReasonCodes#POLICY_NOT_APPLICABLE}, which composes
 * with deny-by-default coordination. Storage failures, malformed stored
 * policies, and attribute condition errors deny with safe reason codes and
 * never allow.</p>
 */
public final class DefaultPolicyEngine implements PolicyEngine {

	private final PolicyStorage storage;

	private final Clock clock;

	/**
	 * Creates an engine using the system UTC clock.
	 *
	 * @param storage policy storage
	 */
	public DefaultPolicyEngine(PolicyStorage storage) {
		this(storage, Clock.systemUTC());
	}

	/**
	 * Creates an engine with an explicit clock for time attribute conditions.
	 *
	 * @param storage policy storage
	 * @param clock clock used for {@code time.now}
	 */
	public DefaultPolicyEngine(PolicyStorage storage, Clock clock) {
		this.storage = Objects.requireNonNull(storage, "storage must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			Map<String, PolicyVersion> activePolicies = loadActivePolicies(request);
			if (activePolicies.isEmpty()) {
				return AuthorizationDecision.abstain(PolicyReasonCodes.POLICY_NOT_APPLICABLE);
			}
			Map<String, Object> attributes = resolveAttributes(request);
			List<MatchingPolicy> matching = new ArrayList<>();
			for (PolicyVersion version : activePolicies.values()) {
				PolicyDefinition definition = version.definition();
				PolicySpecification specification;
				try {
					specification = PolicySpecification.from(definition);
				}
				catch (PolicyValidationException failure) {
					throw evaluationFailure(PolicyReasonCodes.POLICY_INVALID);
				}
				boolean matched = false;
				for (PolicyRule rule : specification.rules()) {
					if (!matchesSelectors(rule, request)) {
						continue;
					}
					if (matchesConditions(rule, attributes)) {
						matched = true;
					}
				}
				if (matched) {
					matching.add(new MatchingPolicy(definition.policyId(), definition.effect(),
							definition.priority(), scopeSpecificity(definition.scope())));
				}
			}
			if (matching.isEmpty()) {
				return AuthorizationDecision.abstain(PolicyReasonCodes.POLICY_NOT_APPLICABLE);
			}
			return combineMatching(matching);
		}
		catch (PolicyEvaluationFailure failure) {
			return AuthorizationDecision.deny(failure.reasonCode());
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
	}

	private Map<String, PolicyVersion> loadActivePolicies(AuthorizationRequest request) {
		Optional<String> tenantId = request.tenant().map(TenantContext::tenantId);
		Optional<String> applicationId = request.applicationId();
		List<PolicyScope> scopes = new ArrayList<>(4);
		scopes.add(PolicyScope.global());
		tenantId.ifPresent(tenant -> scopes.add(PolicyScope.tenant(tenant)));
		applicationId.ifPresent(application -> scopes.add(PolicyScope.application(application)));
		if (tenantId.isPresent() && applicationId.isPresent()) {
			scopes.add(PolicyScope.tenantApplication(tenantId.get(), applicationId.get()));
		}
		Map<String, PolicyVersion> active = new LinkedHashMap<>();
		for (PolicyScope scope : scopes) {
			List<PolicyVersion> versions;
			try {
				versions = this.storage.findActiveByScope(scope);
			}
			catch (RuntimeException failure) {
				throw evaluationFailure(PolicyReasonCodes.POLICY_STORAGE_FAILED);
			}
			if (versions == null) {
				throw evaluationFailure(PolicyReasonCodes.POLICY_STORAGE_FAILED);
			}
			for (PolicyVersion version : versions) {
				if (version == null || !version.active()
						|| !version.definition().scope().equals(scope)) {
					throw evaluationFailure(PolicyReasonCodes.POLICY_STORAGE_FAILED);
				}
				String policyId = version.policyId();
				PolicyVersion previous = active.putIfAbsent(policyId, version);
				if (previous != null && !previous.equals(version)) {
					throw evaluationFailure(PolicyReasonCodes.POLICY_STORAGE_FAILED);
				}
			}
		}
		return active;
	}

	private Map<String, Object> resolveAttributes(AuthorizationRequest request) {
		AuthenticationContext principal = request.principal();
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.putAll(principal.attributes());
		attributes.putAll(request.attributes());
		attributes.put(PolicyAttributes.USER_SUBJECT, principal.subject());
		principal.issuer().ifPresent(value -> attributes.put(PolicyAttributes.USER_ISSUER, value));
		principal.clientId().ifPresent(value -> attributes.put(PolicyAttributes.USER_CLIENT_ID, value));
		attributes.put(PolicyAttributes.USER_ROLES, principal.roles());
		attributes.put(PolicyAttributes.USER_GROUPS, principal.groups());
		attributes.put(PolicyAttributes.GROUP_MEMBERSHIPS, principal.groups());
		request.tenant().ifPresent(tenant -> attributes.put(PolicyAttributes.TENANT_ID, tenant.tenantId()));
		attributes.put(PolicyAttributes.RESOURCE_TYPE, request.resource().type());
		request.resource().id().ifPresent(id -> attributes.put(PolicyAttributes.RESOURCE_ID, id));
		attributes.put(PolicyAttributes.REQUEST_ACTION, request.action().name());
		request.applicationId()
			.ifPresent(application -> attributes.put(PolicyAttributes.REQUEST_APPLICATION_ID, application));
		request.correlationId()
			.ifPresent(correlation -> attributes.put(PolicyAttributes.REQUEST_CORRELATION_ID,
					correlation.value()));
		attributes.put(PolicyAttributes.TIME_NOW, this.clock.instant());
		return Collections.unmodifiableMap(attributes);
	}

	private static boolean matchesSelectors(PolicyRule rule, AuthorizationRequest request) {
		if (rule.resourceType().isPresent()
				&& !rule.resourceType().get().equals(request.resource().type())) {
			return false;
		}
		if (rule.resourceId().isPresent()
				&& !rule.resourceId().get().equals(request.resource().id().orElse(null))) {
			return false;
		}
		if (rule.action().isPresent() && !rule.action().get().equals(request.action().name())) {
			return false;
		}
		if (rule.permission().isPresent()
				&& !request.requiredPermissions().contains(rule.permission().get())) {
			return false;
		}
		if (!rule.roles().isEmpty()
				&& rule.roles().stream().noneMatch(request.principal().roles()::contains)) {
			return false;
		}
		if (!rule.groups().isEmpty()
				&& rule.groups().stream().noneMatch(request.principal().groups()::contains)) {
			return false;
		}
		return true;
	}

	private static boolean matchesConditions(PolicyRule rule, Map<String, Object> attributes) {
		for (PolicyAttributeCondition condition : rule.conditions()) {
			String attribute = condition.attribute();
			boolean present = attributes.containsKey(attribute) && attributes.get(attribute) != null;
			if (!present) {
				if (condition.operator() == PolicyAttributeOperator.EXISTS) {
					return false;
				}
				throw evaluationFailure(PolicyReasonCodes.POLICY_ATTRIBUTE_MISSING);
			}
			Object value = attributes.get(attribute);
			boolean matched;
			try {
				matched = condition.testValue(value);
			}
			catch (IllegalArgumentException | NullPointerException failure) {
				throw evaluationFailure(PolicyReasonCodes.POLICY_ATTRIBUTE_INVALID);
			}
			if (!matched) {
				return false;
			}
		}
		return true;
	}

	private static AuthorizationDecision combineMatching(List<MatchingPolicy> matching) {
		int topPriority = Integer.MIN_VALUE;
		int topSpecificity = Integer.MIN_VALUE;
		for (MatchingPolicy candidate : matching) {
			if (candidate.priority() > topPriority
					|| (candidate.priority() == topPriority && candidate.specificity() > topSpecificity)) {
				topPriority = candidate.priority();
				topSpecificity = candidate.specificity();
			}
		}
		for (MatchingPolicy candidate : matching) {
			if (candidate.priority() == topPriority && candidate.specificity() == topSpecificity
					&& candidate.effect() == PolicyEffect.DENY) {
				return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_DENIED);
			}
		}
		return AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED);
	}

	private static int scopeSpecificity(PolicyScope scope) {
		boolean tenant = scope.tenantId().isPresent();
		boolean application = scope.applicationId().isPresent();
		if (tenant && application) {
			return 3;
		}
		if (tenant || application) {
			return 1;
		}
		return 0;
	}

	private static PolicyEvaluationFailure evaluationFailure(String reasonCode) {
		return new PolicyEvaluationFailure(reasonCode);
	}

	private record MatchingPolicy(String policyId, PolicyEffect effect, int priority, int specificity) {
	}

	private static final class PolicyEvaluationFailure extends RuntimeException {

		private static final long serialVersionUID = 1L;

		private final String reasonCode;

		private PolicyEvaluationFailure(String reasonCode) {
			super(null, null, false, false);
			this.reasonCode = reasonCode;
		}

		private String reasonCode() {
			return this.reasonCode;
		}

	}

}
