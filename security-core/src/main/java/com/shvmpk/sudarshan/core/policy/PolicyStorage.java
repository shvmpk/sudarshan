package com.shvmpk.sudarshan.core.policy;

import java.util.List;
import java.util.Optional;

/**
 * Pluggable persistence contract for versioned authorization policies.
 *
 * <p>Storage implementations must be tenant-aware when multi-tenancy is enabled
 * and must never allow cross-tenant access. Version numbers are assigned
 * atomically and monotonically per {@code policyId}, starting at 1, and version
 * history is append-only.</p>
 */
public interface PolicyStorage {

	/**
	 * Persists a new version of a policy.
	 *
	 * @param definition immutable policy definition
	 * @param makeActive when true, atomically makes the new version active;
	 * when false, the current activation state is left unchanged
	 * @return the stored version
	 */
	PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive);

	/**
	 * Finds the currently active version of a policy.
	 *
	 * @param policyId policy identifier
	 * @return active version, or empty when absent or deactivated
	 */
	Optional<PolicyVersion> findActive(String policyId);

	/**
	 * Finds a specific historical version of a policy.
	 *
	 * @param policyId policy identifier
	 * @param version positive version number
	 * @return matching version, or empty when absent
	 */
	Optional<PolicyVersion> findVersion(String policyId, long version);

	/**
	 * Lists active policies with exactly the supplied scope. Inheritance is
	 * resolved by the policy engine, not by this storage method.
	 *
	 * @param scope exact tenant/application scope
	 * @return immutable list of matching active versions; empty when none
	 */
	List<PolicyVersion> findActiveByScope(PolicyScope scope);

	/**
	 * Returns the complete version history for a policy in ascending version
	 * order.
	 *
	 * @param policyId policy identifier
	 * @return immutable list of versions; empty when absent
	 */
	List<PolicyVersion> findHistory(String policyId);

	/**
	 * Atomically activates a stored policy version.
	 *
	 * @param policyId policy identifier
	 * @param version positive version number
	 * @return activated version, or empty when the policy or version does not
	 * exist
	 */
	Optional<PolicyVersion> activate(String policyId, long version);

	/**
	 * Deactivates the active version of a policy, if any.
	 *
	 * @param policyId policy identifier
	 * @return true when an active version was deactivated
	 */
	boolean deactivate(String policyId);

	/**
	 * Deletes a policy and its versions.
	 *
	 * @param policyId policy identifier
	 * @return true when a policy existed and was deleted
	 */
	boolean delete(String policyId);
}
