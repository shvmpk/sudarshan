package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

/**
 * Thread-safe in-memory {@link PolicyStorage} implementation for policy lifecycle,
 * evaluation, and tests.
 *
 * <p>
 * State is isolated per storage instance, versions are assigned atomically and
 * monotonically per policy starting at 1, history is append-only, and at most one version
 * per policy is active. Stored snapshots are immutable.
 * </p>
 */
public final class InMemoryPolicyStorage implements PolicyStorage {

	private final Clock clock;

	private final Map<String, List<PolicyVersion>> histories = new LinkedHashMap<>();

	/**
	 * Creates storage using the system UTC clock.
	 */
	public InMemoryPolicyStorage() {
		this(Clock.systemUTC());
	}

	/**
	 * Creates storage with an explicit clock.
	 * @param clock clock used for version creation timestamps
	 */
	public InMemoryPolicyStorage(Clock clock) {
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	@Override
	public synchronized PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
		Objects.requireNonNull(definition, "definition must not be null");
		String policyId = definition.policyId();
		List<PolicyVersion> history = this.histories.computeIfAbsent(policyId, ignored -> new ArrayList<>());
		if (!history.isEmpty() && !history.get(0).definition().scope().equals(definition.scope())) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
					"policy scope cannot be changed across versions");
		}
		long nextVersion = history.size() + 1L;
		List<PolicyVersion> updated = new ArrayList<>(history.size() + 1);
		for (PolicyVersion existing : history) {
			boolean active = !makeActive && existing.active();
			updated.add(new PolicyVersion(existing.definition(), existing.version(), active, existing.createdAt()));
		}
		PolicyVersion saved = new PolicyVersion(definition, nextVersion, makeActive, requiredInstant());
		updated.add(saved);
		this.histories.put(policyId, updated);
		return saved;
	}

	@Override
	public synchronized Optional<PolicyVersion> findActive(String policyId) {
		String id = requirePolicyId(policyId);
		List<PolicyVersion> history = this.histories.get(id);
		if (history == null) {
			return Optional.empty();
		}
		for (PolicyVersion version : history) {
			if (version.active()) {
				return Optional.of(version);
			}
		}
		return Optional.empty();
	}

	@Override
	public synchronized Optional<PolicyVersion> findVersion(String policyId, long version) {
		String id = requirePolicyId(policyId);
		if (version < 1) {
			return Optional.empty();
		}
		List<PolicyVersion> history = this.histories.get(id);
		if (history == null) {
			return Optional.empty();
		}
		for (PolicyVersion stored : history) {
			if (stored.version() == version) {
				return Optional.of(stored);
			}
		}
		return Optional.empty();
	}

	@Override
	public synchronized List<PolicyVersion> findActiveByScope(PolicyScope scope) {
		Objects.requireNonNull(scope, "scope must not be null");
		List<PolicyVersion> matching = new ArrayList<>();
		for (List<PolicyVersion> history : this.histories.values()) {
			for (PolicyVersion version : history) {
				if (version.active() && version.definition().scope().equals(scope)) {
					matching.add(version);
				}
			}
		}
		matching.sort(Comparator.comparing(PolicyVersion::policyId));
		return List.copyOf(matching);
	}

	@Override
	public synchronized List<PolicyVersion> findHistory(String policyId) {
		String id = requirePolicyId(policyId);
		List<PolicyVersion> history = this.histories.get(id);
		if (history == null) {
			return List.of();
		}
		return List.copyOf(history);
	}

	@Override
	public synchronized Optional<PolicyVersion> activate(String policyId, long version) {
		String id = requirePolicyId(policyId);
		if (version < 1) {
			return Optional.empty();
		}
		List<PolicyVersion> history = this.histories.get(id);
		if (history == null) {
			return Optional.empty();
		}
		PolicyVersion target = null;
		for (PolicyVersion stored : history) {
			if (stored.version() == version) {
				target = stored;
				break;
			}
		}
		if (target == null) {
			return Optional.empty();
		}
		List<PolicyVersion> updated = new ArrayList<>(history.size());
		PolicyVersion activated = null;
		for (PolicyVersion stored : history) {
			boolean active = stored.version() == version;
			PolicyVersion replacement = new PolicyVersion(stored.definition(), stored.version(), active,
					stored.createdAt());
			updated.add(replacement);
			if (active) {
				activated = replacement;
			}
		}
		this.histories.put(id, updated);
		return Optional.ofNullable(activated);
	}

	@Override
	public synchronized boolean deactivate(String policyId) {
		String id = requirePolicyId(policyId);
		List<PolicyVersion> history = this.histories.get(id);
		if (history == null) {
			return false;
		}
		boolean hadActive = false;
		List<PolicyVersion> updated = new ArrayList<>(history.size());
		for (PolicyVersion stored : history) {
			hadActive |= stored.active();
			updated.add(new PolicyVersion(stored.definition(), stored.version(), false, stored.createdAt()));
		}
		if (!hadActive) {
			return false;
		}
		this.histories.put(id, updated);
		return true;
	}

	@Override
	public synchronized boolean delete(String policyId) {
		String id = requirePolicyId(policyId);
		return this.histories.remove(id) != null;
	}

	private Instant requiredInstant() {
		Instant now = this.clock.instant();
		return Objects.requireNonNull(now, "clock instant must not be null");
	}

	private static String requirePolicyId(String policyId) {
		return ImmutableData.requireText(policyId, "policyId", 255);
	}

}
