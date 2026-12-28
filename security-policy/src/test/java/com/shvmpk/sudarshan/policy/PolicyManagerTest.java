package com.shvmpk.sudarshan.policy;

import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies validated lifecycle operations, version history, activation and deactivation,
 * deletion, and sanitized storage failures.
 */
class PolicyManagerTest {

	private final InMemoryPolicyStorage storage = new InMemoryPolicyStorage(PolicyFixtures.fixedClock());

	private final PolicyManager manager = new PolicyManager(storage, PolicyFixtures.fixedClock());

	@Test
	void createsActiveVersionAndRejectsDuplicatesAndMalformedDefinitions() {
		PolicyDefinition definition = policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW);

		PolicyVersion created = this.manager.create(definition);
		assertEquals(1L, created.version());
		assertTrue(created.active());
		assertEquals(PolicyFixtures.NOW, created.createdAt());
		assertEquals(Optional.of(created), this.manager.findActive("policy-1"));
		assertEquals(List.of(created), this.manager.history("policy-1"));
		assertEquals(1L, this.manager.latestVersionNumber("policy-1"));

		PolicyLifecycleException duplicate = assertThrows(PolicyLifecycleException.class,
				() -> this.manager.create(policy("policy-1", PolicyScope.global(), 2, PolicyEffect.DENY)));
		assertEquals(PolicyReasonCodes.POLICY_ALREADY_EXISTS, duplicate.reasonCode());
		assertEquals(1, this.manager.history("policy-1").size());

		PolicyDefinition malformed = new PolicyDefinition("bad-policy", "Malformed", PolicyScope.global(), 1,
				PolicyEffect.ALLOW, java.util.Map.of("rules", "not-a-list"));
		PolicyValidationException invalid = assertThrows(PolicyValidationException.class,
				() -> this.manager.create(malformed));
		assertEquals(PolicyReasonCodes.POLICY_INVALID, invalid.reasonCode());
		assertTrue(this.manager.history("bad-policy").isEmpty());

		PolicyValidationException nullDefinition = assertThrows(PolicyValidationException.class,
				() -> this.manager.create(null));
		assertEquals(PolicyReasonCodes.POLICY_INVALID, nullDefinition.reasonCode());
		assertTrue(this.manager.clock() != null);
		assertEquals(PolicyFixtures.NOW, this.manager.now());
	}

	@Test
	void updatesAppendInactiveVersionsAndActivationControlsLiveVersion() {
		PolicyDefinition first = policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW);
		PolicyDefinition second = policy("policy-1", PolicyScope.global(), 2, PolicyEffect.DENY);
		PolicyDefinition third = policy("policy-1", PolicyScope.global(), 3, PolicyEffect.ALLOW);

		this.manager.create(first);
		PolicyVersion v2 = this.manager.update(second);
		assertEquals(2L, v2.version());
		assertFalse(v2.active());
		assertEquals(1L, this.manager.findActive("policy-1").orElseThrow().version());
		assertEquals(2, this.manager.history("policy-1").size());

		PolicyVersion activated = this.manager.activate("policy-1", 2);
		assertEquals(2L, activated.version());
		assertTrue(activated.active());
		assertEquals(2L, this.manager.findActive("policy-1").orElseThrow().version());
		assertFalse(this.manager.findVersion("policy-1", 1).orElseThrow().active());

		PolicyVersion v3 = this.manager.update(third);
		assertEquals(3L, v3.version());
		assertEquals(2L, this.manager.findActive("policy-1").orElseThrow().version());
		this.manager.activate("policy-1", 1);
		assertEquals(1L, this.manager.findActive("policy-1").orElseThrow().version());

		assertTrue(this.manager.deactivate("policy-1"));
		assertTrue(this.manager.findActive("policy-1").isEmpty());
		assertFalse(this.manager.deactivate("policy-1"));
		assertTrue(this.manager.activate("policy-1", 3).active());
		assertEquals(3L, this.manager.latestVersionNumber("policy-1"));

		assertTrue(this.manager.delete("policy-1"));
		assertFalse(this.manager.delete("policy-1"));
		assertTrue(this.manager.history("policy-1").isEmpty());
		assertTrue(this.manager.findActive("policy-1").isEmpty());
		assertEquals(0L, this.manager.latestVersionNumber("policy-1"));

		PolicyLifecycleException missingUpdate = assertThrows(PolicyLifecycleException.class,
				() -> this.manager.update(policy("missing", PolicyScope.global(), 1, PolicyEffect.ALLOW)));
		assertEquals(PolicyReasonCodes.POLICY_NOT_FOUND, missingUpdate.reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_NOT_FOUND,
				assertThrows(PolicyLifecycleException.class, () -> this.manager.activate("missing", 1)).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_NOT_FOUND,
				assertThrows(PolicyLifecycleException.class, () -> this.manager.activate("policy-1", 1)).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_NOT_FOUND,
				assertThrows(PolicyLifecycleException.class, () -> this.manager.activate("policy-1", 0)).reasonCode());
		assertTrue(this.manager.findVersion("policy-1", 0).isEmpty());
		assertTrue(this.manager.findVersion("policy-1", 1).isEmpty());
	}

	@Test
	void rejectsMalformedUpdatesWithoutChangingExistingPolicy() {
		this.manager.create(policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW));
		PolicyDefinition malformed = new PolicyDefinition("policy-1", "Malformed", PolicyScope.global(), 1,
				PolicyEffect.ALLOW, java.util.Map.of("rules", List.of(java.util.Map.of("unknown", "value"))));

		PolicyValidationException failure = assertThrows(PolicyValidationException.class,
				() -> this.manager.update(malformed));
		assertEquals(PolicyReasonCodes.POLICY_INVALID, failure.reasonCode());
		assertEquals(1, this.manager.history("policy-1").size());
		assertEquals(1L, this.manager.findActive("policy-1").orElseThrow().version());
	}

	@Test
	void storageFailuresMapToSanitizedLifecycleFailures() {
		PolicyStorage failing = new PolicyStorage() {
			@Override
			public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public Optional<PolicyVersion> findActive(String policyId) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public Optional<PolicyVersion> findVersion(String policyId, long version) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public List<PolicyVersion> findHistory(String policyId) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public Optional<PolicyVersion> activate(String policyId, long version) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public boolean deactivate(String policyId) {
				throw new IllegalStateException("secret-database-detail");
			}

			@Override
			public boolean delete(String policyId) {
				throw new IllegalStateException("secret-database-detail");
			}
		};
		PolicyManager failingManager = new PolicyManager(failing, PolicyFixtures.fixedClock());
		PolicyLifecycleException createFailure = assertThrows(PolicyLifecycleException.class,
				() -> failingManager.create(policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW)));
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED, createFailure.reasonCode());
		assertEquals("policy storage operation failed", createFailure.getMessage());
		assertFalse(createFailure.getMessage().contains("secret"));
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.findActive("policy-1")).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.activate("policy-1", 1))
					.reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.deactivate("policy-1")).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.delete("policy-1")).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.history("policy-1")).reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> failingManager.findVersion("policy-1", 1))
					.reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class,
						() -> failingManager.update(policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW)))
					.reasonCode());

		PolicyStorage nullStorage = new FailingNullStorage();
		PolicyManager nullManager = new PolicyManager(nullStorage, PolicyFixtures.fixedClock());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class,
						() -> nullManager.create(policy("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW)))
					.reasonCode());
		assertEquals(PolicyReasonCodes.POLICY_STORAGE_FAILED,
				assertThrows(PolicyLifecycleException.class, () -> nullManager.deactivate("policy-1")).reasonCode());
		assertThrows(NullPointerException.class, () -> new PolicyManager(null));
		assertThrows(NullPointerException.class, () -> new PolicyManager(failing, null));
		assertThrows(IllegalArgumentException.class, () -> this.manager.activate(" ", 1));
		assertThrows(NullPointerException.class, () -> this.manager.activate(null, 1));
	}

	private static PolicyDefinition policy(String id, PolicyScope scope, int priority, PolicyEffect effect) {
		return PolicyFixtures.policy(id, scope, priority, effect, PolicyFixtures.permissionRule("report:read"));
	}

	private static class FailingNullStorage implements PolicyStorage {

		@Override
		public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
			return null;
		}

		@Override
		public Optional<PolicyVersion> findActive(String policyId) {
			return null;
		}

		@Override
		public Optional<PolicyVersion> findVersion(String policyId, long version) {
			return null;
		}

		@Override
		public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
			return null;
		}

		@Override
		public List<PolicyVersion> findHistory(String policyId) {
			return null;
		}

		@Override
		public Optional<PolicyVersion> activate(String policyId, long version) {
			return null;
		}

		@Override
		public boolean deactivate(String policyId) {
			throw new IllegalStateException("storage unavailable");
		}

		@Override
		public boolean delete(String policyId) {
			throw new IllegalStateException("storage unavailable");
		}

	}

}
