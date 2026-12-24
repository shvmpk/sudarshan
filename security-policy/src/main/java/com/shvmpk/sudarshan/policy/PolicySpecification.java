package com.shvmpk.sudarshan.policy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.policy.PolicyDefinition;

/**
 * Immutable, validated structured policy specification.
 *
 * <p>The specification is stored in {@code PolicyDefinition.specification}
 * under a single {@code rules} list. Unknown fields, invalid selector types,
 * malformed conditions, and empty specifications are rejected so malformed
 * policies are refused at creation/update time and fail closed if encountered
 * from custom storage.</p>
 */
public final class PolicySpecification {

	private static final Set<String> ALLOWED_FIELDS = Set.of("rules");

	private static final int MAX_RULES = 256;

	private final List<PolicyRule> rules;

	private PolicySpecification(List<PolicyRule> rules) {
		this.rules = List.copyOf(rules);
	}

	/**
	 * Parses and validates a policy specification map.
	 *
	 * @param specification immutable policy specification map
	 * @return validated specification
	 * @throws PolicyValidationException when the specification is malformed
	 */
	public static PolicySpecification parse(Map<String, ?> specification) {
		if (specification == null) {
			throw invalid("specification must be an object");
		}
		for (String key : specification.keySet()) {
			if (key == null || !ALLOWED_FIELDS.contains(key)) {
				throw invalid("specification contains unsupported fields");
			}
		}
		Object rulesValue = specification.get("rules");
		if (!(rulesValue instanceof List<?> rawRules) || rawRules.isEmpty()) {
			throw invalid("specification.rules must be a non-empty list of rule objects");
		}
		if (rawRules.size() > MAX_RULES) {
			throw invalid("specification contains too many rules");
		}
		List<PolicyRule> rules = new ArrayList<>(rawRules.size());
		for (int index = 0; index < rawRules.size(); index++) {
			rules.add(PolicyRule.fromMap(rawRules.get(index), "specification.rules[" + index + "]"));
		}
		return new PolicySpecification(rules);
	}

	/**
	 * Parses and validates the specification of a policy definition.
	 *
	 * @param definition policy definition
	 * @return validated specification
	 * @throws PolicyValidationException when the specification is malformed
	 */
	public static PolicySpecification from(PolicyDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		return parse(definition.specification());
	}

	/**
	 * Creates a validated specification from rules.
	 *
	 * @param rules policy rules
	 * @return validated specification
	 * @throws PolicyValidationException when rules are empty or invalid
	 */
	public static PolicySpecification of(List<PolicyRule> rules) {
		if (rules == null || rules.isEmpty()) {
			throw invalid("specification.rules must contain at least one rule");
		}
		if (rules.size() > MAX_RULES) {
			throw invalid("specification contains too many rules");
		}
		List<PolicyRule> copy = new ArrayList<>(rules.size());
		for (PolicyRule rule : rules) {
			if (rule == null) {
				throw invalid("specification rules must not be null");
			}
			copy.add(rule);
		}
		return new PolicySpecification(copy);
	}

	/**
	 * Returns the immutable rules in this specification.
	 *
	 * @return policy rules
	 */
	public List<PolicyRule> rules() {
		return this.rules;
	}

	/**
	 * Encodes this specification as an immutable map suitable for a policy
	 * definition.
	 *
	 * @return immutable specification map
	 */
	public Map<String, Object> toMap() {
		List<Map<String, Object>> encodedRules = new ArrayList<>(this.rules.size());
		for (PolicyRule rule : this.rules) {
			encodedRules.add(rule.toMap());
		}
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("rules", Collections.unmodifiableList(encodedRules));
		return Collections.unmodifiableMap(map);
	}

	private static PolicyValidationException invalid(String message) {
		return new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID, message);
	}

}
