package com.shvmpk.sudarshan.core.policy;

import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable policy content and metadata stored as a new version when changed.
 *
 * <p>The {@code specification} map is an opaque, immutable structured
 * definition interpreted by the selected {@link PolicyEngine}. It must not
 * contain credentials, tokens, or unnecessary personal data.</p>
 *
 * @param policyId stable policy identifier
 * @param name human-readable policy name
 * @param scope tenant/application scope
 * @param priority evaluation priority
 * @param effect effect applied when the policy matches
 * @param specification immutable structured policy definition
 */
public record PolicyDefinition(
		String policyId,
		String name,
		PolicyScope scope,
		int priority,
		PolicyEffect effect,
		Map<String, Object> specification) {

	public PolicyDefinition {
		policyId = ImmutableData.requireText(policyId, "policyId", 255);
		name = ImmutableData.requireText(name, "name", 255);
		scope = Objects.requireNonNull(scope, "scope must not be null");
		effect = Objects.requireNonNull(effect, "effect must not be null");
		specification = ImmutableData.freezeStringMap(specification, "specification", 255);
	}

	@Override
	public String toString() {
		return "PolicyDefinition[policyId=" + policyId
				+ ", name=" + name
				+ ", scope=" + scope
				+ ", priority=" + priority
				+ ", effect=" + effect
				+ ", specificationKeys=" + specification.size() + "]";
	}
}
