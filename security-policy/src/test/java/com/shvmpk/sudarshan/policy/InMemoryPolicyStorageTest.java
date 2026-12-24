package com.shvmpk.sudarshan.policy;

import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies in-memory versioning, activation, scope lookup, deletion, and
 * snapshot immutability.
 */
class InMemoryPolicyStorageTest {

	private final InMemoryPolicyStorage storage = new InMemoryPolicyStorage(PolicyFixtures.fixedClock());

	@Test
	void assignsMonotonicVersionsAndTracksActiveState() {
		PolicyDefinition first = definition("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW);
		PolicyDefinition second = definition("policy-1", PolicyScope.global(), 2, PolicyEffect.DENY);
		PolicyDefinition third = definition("policy-1", PolicyScope.global(), 3, PolicyEffect.ALLOW);
		PolicyDefinition fourth = definition("policy-1", PolicyScope.global(), 4, PolicyEffect.DENY);

		PolicyVersion v1 = this.storage.saveVersion(first, false);
		assertEquals(1, v1.version());
		assertFalse(v1.active());
		assertEquals(PolicyFixtures.NOW, v1.createdAt());
		assertTrue(this.storage.findActive("policy-1").isEmpty());

		PolicyVersion v2 = this.storage.saveVersion(second, true);
		assertEquals(2, v2.version());
		assertTrue(v2.active());
		assertEquals(Optional.of(v2), this.storage.findActive("policy-1"));

		PolicyVersion v3 = this.storage.saveVersion(third, false);
		assertEquals(3, v3.version());
		assertFalse(v3.active());
		assertEquals(Optional.of(v2), this.storage.findActive("policy-1"));
		assertEquals(Optional.of(v3), this.storage.findVersion("policy-1", 3));

		PolicyVersion v4 = this.storage.saveVersion(fourth, true);
		assertEquals(4, v4.version());
		assertTrue(v4.active());
		assertEquals(Optional.of(v4), this.storage.findActive("policy-1"));
		assertFalse(this.storage.findVersion("policy-1", 2).orElseThrow().active());

		List<PolicyVersion> history = this.storage.findHistory("policy-1");
		assertEquals(List.of(1L, 2L, 3L, 4L),
				history.stream().map(PolicyVersion::version).toList());
		assertThrows(UnsupportedOperationException.class, () -> history.add(v1));
		assertTrue(this.storage.findHistory("missing").isEmpty());
		assertTrue(this.storage.findVersion("policy-1", 0).isEmpty());
		assertTrue(this.storage.findVersion("policy-1", 99).isEmpty());
		assertTrue(this.storage.findActive("missing").isEmpty());
	}

	@Test
	void findActiveByScopeFiltersExactScopeAndSortsPolicyIds() {
		this.storage.saveVersion(definition("global-z", PolicyScope.global(), 1, PolicyEffect.ALLOW), true);
		this.storage.saveVersion(definition("global-a", PolicyScope.global(), 2, PolicyEffect.DENY), true);
		this.storage.saveVersion(definition("tenant-a", PolicyScope.tenant("tenant-1"), 3,
				PolicyEffect.ALLOW), true);
		this.storage.saveVersion(definition("app-a", PolicyScope.application("app-1"), 4,
				PolicyEffect.ALLOW), true);
		this.storage.saveVersion(definition("tenant-app", PolicyScope.tenantApplication("tenant-1", "app-1"),
				5, PolicyEffect.DENY), true);
		this.storage.saveVersion(definition("tenant-inactive", PolicyScope.tenant("tenant-1"), 6,
				PolicyEffect.ALLOW), false);

		assertEquals(List.of("global-a", "global-z"), policyIds(PolicyScope.global()));
		assertEquals(List.of("tenant-a"), policyIds(PolicyScope.tenant("tenant-1")));
		assertEquals(List.of("app-a"), policyIds(PolicyScope.application("app-1")));
		assertEquals(List.of("tenant-app"), policyIds(PolicyScope.tenantApplication("tenant-1", "app-1")));
		assertTrue(this.storage.findActiveByScope(PolicyScope.tenant("tenant-2")).isEmpty());
		assertTrue(this.storage.findActiveByScope(PolicyScope.application("app-2")).isEmpty());
		assertTrue(this.storage.findActiveByScope(PolicyScope.tenantApplication("tenant-1", "app-2")).isEmpty());
		assertTrue(this.storage.findActiveByScope(PolicyScope.global()).get(0).active());
		assertThrows(UnsupportedOperationException.class,
				() -> this.storage.findActiveByScope(PolicyScope.global()).add(
						definitionVersion("extra")));
	}

	@Test
	void activationDeactivationAndDeletionAreAtomic() {
		PolicyVersion v1 = this.storage.saveVersion(
				definition("policy-1", PolicyScope.global(), 1, PolicyEffect.ALLOW), true);
		PolicyVersion v2 = this.storage.saveVersion(
				definition("policy-1", PolicyScope.global(), 2, PolicyEffect.DENY), false);

		Optional<PolicyVersion> activated = this.storage.activate("policy-1", 2);
		assertTrue(activated.isPresent());
		assertEquals(2, activated.orElseThrow().version());
		assertTrue(activated.orElseThrow().active());
		assertFalse(this.storage.findVersion("policy-1", 1).orElseThrow().active());
		assertTrue(this.storage.activate("policy-1", 99).isEmpty());
		assertTrue(this.storage.activate("missing", 1).isEmpty());
		assertTrue(this.storage.activate("policy-1", 0).isEmpty());
		assertEquals(2L, this.storage.findActive("policy-1").orElseThrow().version());

		assertTrue(this.storage.deactivate("policy-1"));
		assertTrue(this.storage.findActive("policy-1").isEmpty());
		assertFalse(this.storage.deactivate("policy-1"));
		assertFalse(this.storage.deactivate("missing"));

		assertTrue(this.storage.activate("policy-1", 1).isPresent());
		assertEquals(1L, this.storage.findActive("policy-1").orElseThrow().version());
		assertEquals(v1.version(), this.storage.findActive("policy-1").orElseThrow().version());

		assertTrue(this.storage.delete("policy-1"));
		assertFalse(this.storage.delete("policy-1"));
		assertTrue(this.storage.findHistory("policy-1").isEmpty());
		assertTrue(this.storage.findActive("policy-1").isEmpty());
		assertTrue(this.storage.findVersion("policy-1", 1).isEmpty());
	}

	@Test
	void rejectsInvalidArguments() {
		assertThrows(NullPointerException.class, () -> this.storage.saveVersion(null, true));
		assertThrows(NullPointerException.class, () -> this.storage.findActive(null));
		assertThrows(IllegalArgumentException.class, () -> this.storage.findActive(" "));
		assertThrows(NullPointerException.class, () -> this.storage.findActiveByScope(null));
		assertThrows(NullPointerException.class, () -> new InMemoryPolicyStorage(null));
	}

	private List<String> policyIds(PolicyScope scope) {
		return this.storage.findActiveByScope(scope).stream().map(PolicyVersion::policyId).toList();
	}

	private PolicyVersion definitionVersion(String id) {
		return new PolicyVersion(definition(id, PolicyScope.global(), 1, PolicyEffect.ALLOW), 1, true,
				PolicyFixtures.NOW);
	}

	private static PolicyDefinition definition(String id, PolicyScope scope, int priority, PolicyEffect effect) {
		return PolicyFixtures.policy(id, scope, priority, effect, PolicyFixtures.permissionRule("report:read"));
	}

}
