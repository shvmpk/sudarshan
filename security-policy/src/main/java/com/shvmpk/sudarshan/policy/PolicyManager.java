package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Validated policy lifecycle operations backed by a {@link PolicyStorage}.
 *
 * <p>
 * Creation validates the policy specification and stores version 1 active. Modification
 * validates the definition and appends an inactive version while leaving the active
 * version unchanged until explicitly activated. Activation, rollback, deactivation,
 * deletion, and history reads delegate atomically to storage. Mutation listeners are
 * notified after committed state changes so policy decision caches invalidate promptly.
 * Storage failures are surfaced as sanitized lifecycle failures with safe reason codes.
 * </p>
 */
public final class PolicyManager {

	private static final Logger log = LoggerFactory.getLogger(PolicyManager.class);

	private final PolicyStorage storage;

	private final Clock clock;

	private final List<PolicyMutationListener> mutationListeners;

	/**
	 * Creates a manager using the system UTC clock and no mutation listeners.
	 * @param storage policy storage
	 */
	public PolicyManager(PolicyStorage storage) {
		this(storage, Clock.systemUTC(), List.of());
	}

	/**
	 * Creates a manager with an explicit clock for version timestamps.
	 * @param storage policy storage
	 * @param clock clock used by storage when timestamps are assigned
	 */
	public PolicyManager(PolicyStorage storage, Clock clock) {
		this(storage, clock, List.of());
	}

	/**
	 * Creates a manager with an explicit clock and mutation listeners.
	 * @param storage policy storage
	 * @param clock clock used by storage when timestamps are assigned
	 * @param mutationListeners ordered listeners invoked after committed policy mutations
	 */
	public PolicyManager(PolicyStorage storage, Clock clock, List<PolicyMutationListener> mutationListeners) {
		this.storage = Objects.requireNonNull(storage, "storage must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		Objects.requireNonNull(mutationListeners, "mutationListeners must not be null");
		this.mutationListeners = List.copyOf(mutationListeners);
	}

	/**
	 * Returns the clock associated with lifecycle operations.
	 * @return clock
	 */
	public Clock clock() {
		return this.clock;
	}

	/**
	 * Validates and creates a new policy as active version 1.
	 * @param definition policy definition
	 * @return created active version
	 * @throws PolicyValidationException when the definition or specification is malformed
	 * @throws PolicyLifecycleException when the policy already exists or storage fails
	 */
	public PolicyVersion create(PolicyDefinition definition) {
		validate(definition);
		String policyId = definition.policyId();
		List<PolicyVersion> history = storage(() -> this.storage.findHistory(policyId));
		if (history == null) {
			throw storageFailed();
		}
		if (!history.isEmpty()) {
			throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_ALREADY_EXISTS, "policy already exists");
		}
		PolicyVersion created = storage(() -> this.storage.saveVersion(definition, true));
		if (created == null) {
			throw storageFailed();
		}
		notifyMutation(new PolicyMutationEvent(PolicyMutationType.CREATED, policyId,
				Optional.of(created.definition().scope()), Optional.of(created.version()), now()));
		return created;
	}

	/**
	 * Validates and appends a new inactive version of an existing policy.
	 * @param definition updated policy definition
	 * @return stored inactive version
	 * @throws PolicyValidationException when the definition or specification is malformed
	 * @throws PolicyLifecycleException when the policy does not exist or storage fails
	 */
	public PolicyVersion update(PolicyDefinition definition) {
		validate(definition);
		String policyId = definition.policyId();
		List<PolicyVersion> history = storage(() -> this.storage.findHistory(policyId));
		if (history == null) {
			throw storageFailed();
		}
		if (history.isEmpty()) {
			throw new PolicyLifecycleException(PolicyReasonCodes.POLICY_NOT_FOUND, "policy was not found");
		}
		PolicyVersion updated = storage(() -> this.storage.saveVersion(definition, false));
		if (updated == null) {
			throw storageFailed();
		}
		notifyMutation(new PolicyMutationEvent(PolicyMutationType.UPDATED, policyId,
				Optional.of(updated.definition().scope()), Optional.of(updated.version()), now()));
		return updated;
	}

	/**
	 * Activates a stored policy version, deactivating any previously active version of
	 * the same policy.
	 * @param policyId policy identifier
	 * @param version positive version number
	 * @return activated version
	 * @throws PolicyLifecycleException when the policy or version is missing or storage
	 * fails
	 */
	public PolicyVersion activate(String policyId, long version) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		if (version < 1) {
			throw notFound();
		}
		Optional<PolicyVersion> activated = storage(() -> this.storage.activate(id, version));
		if (activated == null) {
			throw storageFailed();
		}
		if (activated.isEmpty()) {
			throw notFound();
		}
		PolicyVersion stored = activated.get();
		if (stored.version() != version || !stored.policyId().equals(id) || !stored.active()) {
			throw storageFailed();
		}
		notifyMutation(new PolicyMutationEvent(PolicyMutationType.ACTIVATED, id,
				Optional.of(stored.definition().scope()), Optional.of(stored.version()), now()));
		return stored;
	}

	/**
	 * Validates a historical policy version and atomically rolls back the policy by
	 * activating that version.
	 * @param policyId policy identifier
	 * @param targetVersion historical positive version number
	 * @return activated historical version
	 * @throws PolicyValidationException when the target version fails validation
	 * @throws PolicyLifecycleException when the policy/version does not exist or storage
	 * fails
	 */
	public PolicyVersion rollback(String policyId, long targetVersion) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		if (targetVersion < 1) {
			throw notFound();
		}
		Optional<PolicyVersion> target = storage(() -> this.storage.findVersion(id, targetVersion));
		if (target == null) {
			throw storageFailed();
		}
		if (target.isEmpty()) {
			throw notFound();
		}
		validate(target.get().definition());
		Optional<PolicyVersion> activated = storage(() -> this.storage.activate(id, targetVersion));
		if (activated == null) {
			throw storageFailed();
		}
		if (activated.isEmpty()) {
			throw notFound();
		}
		PolicyVersion stored = activated.get();
		if (stored.version() != targetVersion || !stored.policyId().equals(id) || !stored.active()) {
			throw storageFailed();
		}
		notifyMutation(new PolicyMutationEvent(PolicyMutationType.ROLLED_BACK, id,
				Optional.of(stored.definition().scope()), Optional.of(stored.version()), now()));
		return stored;
	}

	/**
	 * Lists active policies matching the exact supplied scope.
	 * @param scope exact tenant/application scope
	 * @return immutable list of active versions
	 */
	public List<PolicyVersion> listActiveByScope(PolicyScope scope) {
		Objects.requireNonNull(scope, "scope must not be null");
		List<PolicyVersion> versions = storage(() -> this.storage.findActiveByScope(scope));
		if (versions == null) {
			throw storageFailed();
		}
		return versions;
	}

	/**
	 * Deactivates the currently active version of a policy, if any.
	 * @param policyId policy identifier
	 * @return true when an active version was deactivated
	 * @throws PolicyLifecycleException when storage fails
	 */
	public boolean deactivate(String policyId) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		Boolean deactivated = storage(() -> this.storage.deactivate(id));
		if (deactivated == null) {
			throw storageFailed();
		}
		if (deactivated) {
			notifyMutation(new PolicyMutationEvent(PolicyMutationType.DEACTIVATED, id, Optional.empty(),
					Optional.empty(), now()));
		}
		return deactivated;
	}

	/**
	 * Deletes a policy and all of its versions.
	 * @param policyId policy identifier
	 * @return true when a policy existed and was deleted
	 * @throws PolicyLifecycleException when storage fails
	 */
	public boolean delete(String policyId) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		Boolean deleted = storage(() -> this.storage.delete(id));
		if (deleted == null) {
			throw storageFailed();
		}
		if (deleted) {
			notifyMutation(
					new PolicyMutationEvent(PolicyMutationType.DELETED, id, Optional.empty(), Optional.empty(), now()));
		}
		return deleted;
	}

	/**
	 * Finds the active version of a policy.
	 * @param policyId policy identifier
	 * @return active version, or empty when absent or deactivated
	 * @throws PolicyLifecycleException when storage fails
	 */
	public Optional<PolicyVersion> findActive(String policyId) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		Optional<PolicyVersion> active = storage(() -> this.storage.findActive(id));
		if (active == null) {
			throw storageFailed();
		}
		return active;
	}

	/**
	 * Finds a specific historical policy version.
	 * @param policyId policy identifier
	 * @param version positive version number
	 * @return matching version, or empty when absent
	 * @throws PolicyLifecycleException when storage fails
	 */
	public Optional<PolicyVersion> findVersion(String policyId, long version) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		if (version < 1) {
			return Optional.empty();
		}
		Optional<PolicyVersion> stored = storage(() -> this.storage.findVersion(id, version));
		if (stored == null) {
			throw storageFailed();
		}
		return stored;
	}

	/**
	 * Returns the complete version history of a policy.
	 * @param policyId policy identifier
	 * @return immutable history ordered by ascending version
	 * @throws PolicyLifecycleException when storage fails
	 */
	public List<PolicyVersion> history(String policyId) {
		String id = ImmutableData.requireText(policyId, "policyId", 255);
		List<PolicyVersion> history = storage(() -> this.storage.findHistory(id));
		if (history == null) {
			throw storageFailed();
		}
		return history;
	}

	/**
	 * Returns the latest stored version number for a policy.
	 * @param policyId policy identifier
	 * @return latest version number, or zero when the policy does not exist
	 */
	public long latestVersionNumber(String policyId) {
		List<PolicyVersion> history = history(policyId);
		long latest = 0;
		for (PolicyVersion version : history) {
			if (version == null) {
				throw storageFailed();
			}
			latest = Math.max(latest, version.version());
		}
		return latest;
	}

	private void notifyMutation(PolicyMutationEvent event) {
		for (PolicyMutationListener listener : this.mutationListeners) {
			try {
				listener.onMutation(event);
			}
			catch (RuntimeException failure) {
				log.warn("Policy mutation listener failed for policyId={} type={}", event.policyId(), event.type());
			}
		}
	}

	private static void validate(PolicyDefinition definition) {
		if (definition == null) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID, "policy definition must not be null");
		}
		PolicySpecification.from(definition);
	}

	private static <T> T storage(Supplier<T> operation) {
		try {
			return operation.get();
		}
		catch (PolicyValidationException | PolicyLifecycleException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw storageFailed();
		}
	}

	private static PolicyLifecycleException storageFailed() {
		return new PolicyLifecycleException(PolicyReasonCodes.POLICY_STORAGE_FAILED, "policy storage operation failed");
	}

	private static PolicyLifecycleException notFound() {
		return new PolicyLifecycleException(PolicyReasonCodes.POLICY_NOT_FOUND,
				"policy or policy version was not found");
	}

	/**
	 * Returns the current UTC instant from the configured clock.
	 * @return current instant
	 */
	public Instant now() {
		return this.clock.instant();
	}

}
