package com.shvmpk.sudarshan.core.policy;

import java.time.Instant;
import java.util.Objects;

/**
 * Persisted version of a {@link PolicyDefinition}.
 *
 * @param definition immutable policy definition
 * @param version monotonically increasing policy version starting at 1
 * @param active whether this version is the currently active version
 * @param createdAt creation timestamp
 */
public record PolicyVersion(PolicyDefinition definition, long version, boolean active, Instant createdAt) {

	public PolicyVersion {
		definition = Objects.requireNonNull(definition, "definition must not be null");
		if (version < 1) {
			throw new IllegalArgumentException("version must be greater than or equal to 1");
		}
		createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
	}

	public String policyId() {
		return definition.policyId();
	}

	@Override
	public String toString() {
		return "PolicyVersion[policyId=" + policyId()
				+ ", version=" + version
				+ ", active=" + active
				+ ", createdAt=" + createdAt
				+ ", definition=" + definition + "]";
	}
}
