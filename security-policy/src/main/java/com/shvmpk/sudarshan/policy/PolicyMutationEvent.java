package com.shvmpk.sudarshan.policy;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.policy.PolicyScope;

/**
 * Immutable event emitted after a policy mutation commits.
 *
 * @param type mutation type
 * @param policyId policy identifier
 * @param scope optional policy scope when known
 * @param version optional version affected
 * @param occurredAt UTC instant when the mutation completed
 */
public record PolicyMutationEvent(PolicyMutationType type, String policyId, Optional<PolicyScope> scope,
		Optional<Long> version, Instant occurredAt) {

	public PolicyMutationEvent {
		type = Objects.requireNonNull(type, "type must not be null");
		policyId = ImmutableData.requireText(policyId, "policyId", 255);
		scope = Objects.requireNonNull(scope, "scope must not be null");
		version = Objects.requireNonNull(version, "version must not be null");
		if (version.isPresent() && version.get() < 1) {
			throw new IllegalArgumentException("version must be greater than or equal to 1");
		}
		occurredAt = Objects.requireNonNull(occurredAt, "occurredAt must not be null");
	}

}
