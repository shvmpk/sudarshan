package com.shvmpk.sudarshan.policy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies centralized policy evaluation, version activation, priority and
 * scoped inheritance, role/group permission mappings, attribute conditions,
 * malformed policy rejection, storage failures, and deny-by-default behavior.
 */
class DefaultPolicyEngineTest {

	private final InMemoryPolicyStorage storage = new InMemoryPolicyStorage(PolicyFixtures.fixedClock());

	private final PolicyManager manager = new PolicyManager(this.storage, PolicyFixtures.fixedClock());

	private final DefaultPolicyEngine engine = new DefaultPolicyEngine(this.storage, PolicyFixtures.fixedClock());

	@Test
	void evaluatesRoleAndGroupToPermissionMappings() {
		this.manager.create(PolicyFixtures.policy("role-mapping", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				PolicyRule.builder().permission("report:read").role("REPORT_VIEWER").build()));
		this.manager.create(PolicyFixtures.policy("group-mapping", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				PolicyRule.builder().permission("invoice:read").group("FINANCE").build()));
		this.manager.create(PolicyFixtures.policy("combined-mapping", PolicyScope.global(), 0,
				PolicyEffect.ALLOW,
				PolicyRule.builder().permission("payroll:run").role("PAYROLL_OPERATOR").group("HR").build()));

		AuthorizationDecision roleAllowed = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("alice").roles(List.of("REPORT_VIEWER")).build(),
				"report", "read", Permission.of("report:read")));
		assertTrue(roleAllowed.isAllowed());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), roleAllowed.reasonCodes());

		AuthorizationDecision roleMissing = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("alice").roles(List.of("OTHER")).build(),
				"report", "read", Permission.of("report:read")));
		assertTrue(roleMissing.isAbstained());
		assertEquals(List.of(PolicyReasonCodes.POLICY_NOT_APPLICABLE), roleMissing.reasonCodes());

		AuthorizationDecision groupAllowed = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("bob").groups(List.of("FINANCE")).build(),
				"invoice", "read", Permission.of("invoice:read")));
		assertTrue(groupAllowed.isAllowed());

		AuthorizationDecision wrongPermission = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("bob").groups(List.of("FINANCE")).build(),
				"invoice", "write", Permission.of("invoice:write")));
		assertTrue(wrongPermission.isAbstained());

		AuthorizationDecision missingGroup = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("carol").roles(List.of("PAYROLL_OPERATOR")).build(),
				"payroll", "run", Permission.of("payroll:run")));
		assertTrue(missingGroup.isAbstained());

		AuthorizationDecision bothPresent = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.builder("carol")
					.roles(List.of("PAYROLL_OPERATOR"))
					.groups(List.of("HR"))
					.build(),
				"payroll", "run", Permission.of("payroll:run")));
		assertTrue(bothPresent.isAllowed());
	}

	@Test
	void evaluatesResourceActionAndAttributeConditionsWithTrustedBuiltIns() {
		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put("risk.score", 7);
		this.manager.create(PolicyFixtures.policy("attributes", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				PolicyRule.builder()
					.resourceType("report")
					.resourceId("report-1")
					.action("READ")
					.permission("report:read")
					.condition(PolicyAttributeCondition.equals("department", "finance"))
					.condition(PolicyAttributeCondition.contains(PolicyAttributes.USER_ROLES,
							"ANALYST"))
					.condition(PolicyAttributeCondition.startsWith(PolicyAttributes.USER_SUBJECT, "alice"))
					.condition(PolicyAttributeCondition.exists(PolicyAttributes.TENANT_ID))
					.condition(PolicyAttributeCondition.greaterThan("risk.score", 5))
					.condition(PolicyAttributeCondition.between("risk.score", 1, 10))
					.condition(PolicyAttributeCondition.after(PolicyAttributes.TIME_NOW,
							PolicyFixtures.NOW.minusSeconds(60)))
					.build()));

		AuthenticationContext spoofedPrincipal = AuthenticationContext.builder("alice")
			.roles(List.of("ANALYST"))
			.attributes(Map.of("department", "finance", PolicyAttributes.USER_SUBJECT, "spoofed-admin"))
			.build();
		AuthorizationRequest request = PolicyFixtures.request(spoofedPrincipal, "report", "report-1", "READ",
				"tenant-1", null, List.of(Permission.of("report:read")), attributes);
		AuthorizationDecision allowed = this.engine.evaluate(request);
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), allowed.reasonCodes());

		Map<String, Object> wrongScore = new LinkedHashMap<>(attributes);
		wrongScore.put("risk.score", 2);
		AuthorizationDecision noMatch = this.engine.evaluate(PolicyFixtures.request(spoofedPrincipal, "report",
				"report-1", "READ", "tenant-1", null, List.of(Permission.of("report:read")), wrongScore));
		assertTrue(noMatch.isAbstained());
		assertEquals(List.of(PolicyReasonCodes.POLICY_NOT_APPLICABLE), noMatch.reasonCodes());

		AuthorizationDecision wrongResource = this.engine.evaluate(PolicyFixtures.request(spoofedPrincipal,
				"report", "report-2", "READ", "tenant-1", null, List.of(Permission.of("report:read")),
				attributes));
		assertTrue(wrongResource.isAbstained());

		AuthorizationDecision wrongAction = this.engine.evaluate(PolicyFixtures.request(spoofedPrincipal,
				"report", "report-1", "WRITE", "tenant-1", null, List.of(Permission.of("report:read")),
				attributes));
		assertTrue(wrongAction.isAbstained());
	}

	@Test
	void missingOrInvalidAttributeConditionDeniesFailClosed() {
		this.manager.create(PolicyFixtures.policy("missing-attribute", PolicyScope.global(), 0,
				PolicyEffect.ALLOW,
				PolicyRule.builder()
					.permission("report:read")
					.condition(PolicyAttributeCondition.equals("missing.attribute", "value"))
					.build()));
		AuthorizationDecision missing = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertTrue(missing.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ATTRIBUTE_MISSING), missing.reasonCodes());

		this.storage.delete("missing-attribute");
		this.manager.create(PolicyFixtures.policy("missing-not-equals", PolicyScope.global(), 0,
				PolicyEffect.ALLOW,
				PolicyRule.builder()
					.permission("report:read")
					.condition(PolicyAttributeCondition.notEquals("missing.attribute", "value"))
					.build()));
		AuthorizationDecision missingNotEquals = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertTrue(missingNotEquals.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ATTRIBUTE_MISSING),
				missingNotEquals.reasonCodes());

		this.storage.delete("missing-not-equals");
		this.manager.create(PolicyFixtures.policy("invalid-attribute", PolicyScope.global(), 0,
				PolicyEffect.ALLOW,
				PolicyRule.builder()
					.permission("report:read")
					.condition(PolicyAttributeCondition.greaterThan("risk.score", 5))
					.build()));
		AuthorizationDecision invalid = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertTrue(invalid.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ATTRIBUTE_MISSING), invalid.reasonCodes());

		AuthorizationDecision invalidType = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", null, "read", null, null,
				List.of(Permission.of("report:read")), Map.of("risk.score", "high")));
		assertTrue(invalidType.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ATTRIBUTE_INVALID), invalidType.reasonCodes());

		this.storage.delete("invalid-attribute");
		this.manager.create(PolicyFixtures.policy("missing-exists", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				PolicyRule.builder()
					.permission("report:read")
					.condition(PolicyAttributeCondition.exists("absent.attribute"))
					.build()));
		AuthorizationDecision existsMissing = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertTrue(existsMissing.isAbstained());
		assertEquals(List.of(PolicyReasonCodes.POLICY_NOT_APPLICABLE), existsMissing.reasonCodes());
	}

	@Test
	void scopedInheritanceResolvesGlobalTenantApplicationAndCombinedScopes() {
		AuthorizationRequest request = PolicyFixtures.request(AuthenticationContext.of("alice"), "report",
				"read", Permission.of("report:read"));
		this.manager.create(PolicyFixtures.policy("global-deny", PolicyScope.global(), 0, PolicyEffect.DENY,
				PolicyFixtures.permissionRule("report:read")));
		assertDenied(this.engine.evaluate(request), PolicyReasonCodes.POLICY_DENIED);

		this.manager.create(PolicyFixtures.policy("tenant-allow", PolicyScope.tenant("tenant-1"), 0,
				PolicyEffect.ALLOW, PolicyFixtures.permissionRule("report:read")));
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE)));
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE_APP_ONE)));
		assertDenied(this.engine.evaluate(request(Path.TENANT_TWO)), PolicyReasonCodes.POLICY_DENIED);

		this.manager.create(PolicyFixtures.policy("application-allow", PolicyScope.application("app-1"), 0,
				PolicyEffect.ALLOW, PolicyFixtures.permissionRule("report:read")));
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE_APP_ONE)));
		assertAllowed(this.engine.evaluate(request(Path.APP_ONE)));

		this.manager.create(PolicyFixtures.policy("tenant-app-deny",
				PolicyScope.tenantApplication("tenant-1", "app-1"), 0, PolicyEffect.DENY,
				PolicyFixtures.permissionRule("report:read")));
		assertDenied(this.engine.evaluate(request(Path.TENANT_ONE_APP_ONE)),
				PolicyReasonCodes.POLICY_DENIED);
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE)));
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE_APP_TWO)));
		assertDenied(this.engine.evaluate(request(Path.TENANT_TWO)), PolicyReasonCodes.POLICY_DENIED);
	}

	@Test
	void priorityWinsAcrossScopesAndEqualPrecedenceDenyOverrides() {
		this.manager.create(PolicyFixtures.policy("global-deny-high", PolicyScope.global(), 10,
				PolicyEffect.DENY, PolicyFixtures.permissionRule("report:read")));
		this.manager.create(PolicyFixtures.policy("tenant-allow-low", PolicyScope.tenant("tenant-1"), 5,
				PolicyEffect.ALLOW, PolicyFixtures.permissionRule("report:read")));
		assertDenied(this.engine.evaluate(request(Path.TENANT_ONE)), PolicyReasonCodes.POLICY_DENIED);

		this.manager.create(PolicyFixtures.policy("tenant-allow-high", PolicyScope.tenant("tenant-1"), 20,
				PolicyEffect.ALLOW, PolicyFixtures.permissionRule("report:read")));
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE)));

		this.manager.create(PolicyFixtures.policy("application-deny-equal", PolicyScope.application("app-1"),
				20, PolicyEffect.DENY, PolicyFixtures.permissionRule("report:read")));
		assertDenied(this.engine.evaluate(request(Path.TENANT_ONE_APP_ONE)),
				PolicyReasonCodes.POLICY_DENIED);
		assertAllowed(this.engine.evaluate(request(Path.TENANT_ONE)));
		assertDenied(this.engine.evaluate(request(Path.APP_ONE)), PolicyReasonCodes.POLICY_DENIED);
	}

	@Test
	void versionActivationChangesLiveDecisions() {
		PolicyVersion v1 = this.manager.create(PolicyFixtures.policy("versioned", PolicyScope.global(), 0,
				PolicyEffect.ALLOW, PolicyFixtures.permissionRule("report:read")));
		AuthorizationRequest request = PolicyFixtures.request(AuthenticationContext.of("alice"), "report",
				"read", Permission.of("report:read"));
		assertAllowed(this.engine.evaluate(request));

		this.manager.update(PolicyFixtures.policy("versioned", PolicyScope.global(), 0, PolicyEffect.DENY,
				PolicyFixtures.permissionRule("report:read")));
		assertAllowed(this.engine.evaluate(request));

		this.manager.activate("versioned", 2);
		assertDenied(this.engine.evaluate(request), PolicyReasonCodes.POLICY_DENIED);

		this.manager.activate("versioned", 1);
		assertAllowed(this.engine.evaluate(request));

		this.manager.deactivate("versioned");
		AuthorizationDecision inactive = this.engine.evaluate(request);
		assertTrue(inactive.isAbstained());
		assertEquals(List.of(PolicyReasonCodes.POLICY_NOT_APPLICABLE), inactive.reasonCodes());
		assertEquals(v1.version(), this.manager.findVersion("versioned", 1).orElseThrow().version());
		assertEquals(2L, this.manager.history("versioned").get(1).version());
	}

	@Test
	void malformedStoredPoliciesDenyWithSafeReasonCode() {
		this.storage.saveVersion(new PolicyDefinition("malformed", "Malformed", PolicyScope.global(), 0,
				PolicyEffect.ALLOW, Map.of("rules", "broken")), true);
		AuthorizationDecision decision = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertDenied(decision, PolicyReasonCodes.POLICY_INVALID);
		assertEquals(List.of(PolicyReasonCodes.POLICY_INVALID), decision.reasonCodes());
		assertFalse(decision.reasonCodes().toString().contains("broken"));

		this.storage.delete("malformed");
		this.storage.saveVersion(new PolicyDefinition("malformed-condition", "Malformed", PolicyScope.global(),
				0, PolicyEffect.ALLOW,
				Map.of("rules", List.of(Map.of("permission", "report:read", "conditions",
						List.of(Map.of("attribute", "x", "operator", "BAD", "operands",
								List.of("value"))))))), true);
		AuthorizationDecision conditionDecision = this.engine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertDenied(conditionDecision, PolicyReasonCodes.POLICY_INVALID);
	}

	@Test
	void storageFailuresAndInvalidStorageResponsesDenySafely() {
		PolicyStorage failing = new FailingPolicyStorage();
		DefaultPolicyEngine failingEngine = new DefaultPolicyEngine(failing, PolicyFixtures.fixedClock());
		AuthorizationDecision failed = failingEngine.evaluate(PolicyFixtures.request(
				AuthenticationContext.of("alice"), "report", "read", Permission.of("report:read")));
		assertDenied(failed, PolicyReasonCodes.POLICY_STORAGE_FAILED);
		assertEquals(List.of(PolicyReasonCodes.POLICY_STORAGE_FAILED), failed.reasonCodes());
		assertFalse(failed.reasonCodes().toString().contains("secret"));

		PolicyStorage nullList = new PolicyStorage() {
			@Override
			public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
				throw new UnsupportedOperationException();
			}

			@Override
			public Optional<PolicyVersion> findActive(String policyId) {
				return Optional.empty();
			}

			@Override
			public Optional<PolicyVersion> findVersion(String policyId, long version) {
				return Optional.empty();
			}

			@Override
			public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
				return null;
			}

			@Override
			public List<PolicyVersion> findHistory(String policyId) {
				return List.of();
			}

			@Override
			public Optional<PolicyVersion> activate(String policyId, long version) {
				return Optional.empty();
			}

			@Override
			public boolean deactivate(String policyId) {
				return false;
			}

			@Override
			public boolean delete(String policyId) {
				return false;
			}
		};
		DefaultPolicyEngine nullListEngine = new DefaultPolicyEngine(nullList, PolicyFixtures.fixedClock());
		assertDenied(nullListEngine.evaluate(PolicyFixtures.request(AuthenticationContext.of("alice"),
				"report", "read", Permission.of("report:read"))), PolicyReasonCodes.POLICY_STORAGE_FAILED);

		PolicyStorage wrongScope = new SinglePolicyStorage(new PolicyVersion(
				PolicyFixtures.policy("wrong-scope", PolicyScope.tenant("other"), 0, PolicyEffect.ALLOW,
						PolicyFixtures.permissionRule("report:read")),
				1, true, PolicyFixtures.NOW));
		DefaultPolicyEngine wrongScopeEngine = new DefaultPolicyEngine(wrongScope, PolicyFixtures.fixedClock());
		assertDenied(wrongScopeEngine.evaluate(PolicyFixtures.request(AuthenticationContext.of("alice"),
				"report", "read", Permission.of("report:read"))), PolicyReasonCodes.POLICY_STORAGE_FAILED);
	}

	@Test
	void denyByDefaultComposesWithCentralCoordinator() {
		AuthorizationContributor contributor = new PolicyAuthorizationContributor(this.engine);
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(contributor));
		AuthorizationRequest request = PolicyFixtures.request(AuthenticationContext.of("alice"), "report",
				"read", Permission.of("report:read"));

		AuthorizationDecision noPolicy = coordinator.authorize(request);
		assertTrue(noPolicy.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noPolicy.reasonCodes());

		this.manager.create(PolicyFixtures.policy("allow", PolicyScope.global(), 0, PolicyEffect.ALLOW,
				PolicyFixtures.permissionRule("report:read")));
		AuthorizationDecision allowed = coordinator.authorize(request);
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), allowed.reasonCodes());

		this.manager.create(PolicyFixtures.policy("deny", PolicyScope.global(), 1, PolicyEffect.DENY,
				PolicyFixtures.permissionRule("report:read")));
		AuthorizationDecision denied = coordinator.authorize(request);
		assertTrue(denied.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_DENIED), denied.reasonCodes());

		AuthorizationRequest unmatched = PolicyFixtures.request(AuthenticationContext.of("alice"), "invoice",
				"read", Permission.of("invoice:read"));
		AuthorizationDecision noMatch = coordinator.authorize(unmatched);
		assertTrue(noMatch.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noMatch.reasonCodes());
		assertThrows(NullPointerException.class, () -> this.engine.evaluate(null));
	}

	private void assertAllowed(AuthorizationDecision decision) {
		assertTrue(decision.isAllowed(), () -> "expected allow but was " + decision);
		assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), decision.reasonCodes());
	}

	private static void assertDenied(AuthorizationDecision decision, String reasonCode) {
		assertTrue(decision.isDenied(), () -> "expected deny but was " + decision);
		assertEquals(List.of(reasonCode), decision.reasonCodes());
	}

	private static AuthorizationRequest request(Path path) {
		String tenant = switch (path) {
			case TENANT_ONE, TENANT_ONE_APP_ONE, TENANT_ONE_APP_TWO -> "tenant-1";
			case TENANT_TWO -> "tenant-2";
			default -> null;
		};
		String application = switch (path) {
			case APP_ONE, TENANT_ONE_APP_ONE -> "app-1";
			case TENANT_ONE_APP_TWO -> "app-2";
			default -> null;
		};
		return PolicyFixtures.request(AuthenticationContext.of("alice"), "report", null, "read", tenant,
				application, List.of(Permission.of("report:read")), Map.of());
	}

	private enum Path {
		GLOBAL, TENANT_ONE, TENANT_ONE_APP_ONE, TENANT_TWO, APP_ONE, TENANT_ONE_APP_TWO
	}

	private static class FailingPolicyStorage implements PolicyStorage {

		@Override
		public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public Optional<PolicyVersion> findActive(String policyId) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public Optional<PolicyVersion> findVersion(String policyId, long version) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public List<PolicyVersion> findHistory(String policyId) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public Optional<PolicyVersion> activate(String policyId, long version) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public boolean deactivate(String policyId) {
			throw new IllegalStateException("secret-storage");
		}

		@Override
		public boolean delete(String policyId) {
			throw new IllegalStateException("secret-storage");
		}

	}

	private static final class SinglePolicyStorage implements PolicyStorage {

		private final PolicyVersion version;

		private SinglePolicyStorage(PolicyVersion version) {
			this.version = version;
		}

		@Override
		public PolicyVersion saveVersion(PolicyDefinition definition, boolean makeActive) {
			throw new UnsupportedOperationException();
		}

		@Override
		public Optional<PolicyVersion> findActive(String policyId) {
			return Optional.of(this.version);
		}

		@Override
		public Optional<PolicyVersion> findVersion(String policyId, long version) {
			return Optional.of(this.version);
		}

		@Override
		public List<PolicyVersion> findActiveByScope(PolicyScope scope) {
			return List.of(this.version);
		}

		@Override
		public List<PolicyVersion> findHistory(String policyId) {
			return List.of(this.version);
		}

		@Override
		public Optional<PolicyVersion> activate(String policyId, long version) {
			throw new UnsupportedOperationException();
		}

		@Override
		public boolean deactivate(String policyId) {
			throw new UnsupportedOperationException();
		}

		@Override
		public boolean delete(String policyId) {
			throw new UnsupportedOperationException();
		}

	}

}
