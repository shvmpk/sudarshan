package com.shvmpk.sudarshan.policy;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies policy rule, condition, and specification validation, immutability,
 * and operator behavior.
 */
class PolicyModelsTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	@Test
	void policySpecificationRoundTripsRulesAndIsImmutable() {
		PolicyRule rule = PolicyRule.builder()
			.resourceType("report")
			.resourceId("report-1")
			.action("READ")
			.permission("report:read")
			.role("REPORT_VIEWER")
			.role("AUDITOR")
			.group("FINANCE")
			.condition(PolicyAttributeCondition.equals("department", "finance"))
			.condition(PolicyAttributeCondition.greaterThan("risk.score", 5))
			.condition(PolicyAttributeCondition.between("risk.score", 1, 10))
			.condition(PolicyAttributeCondition.in("user.roles", List.of("REPORT_VIEWER", "AUDITOR")))
			.build();
		PolicySpecification specification = PolicySpecification.of(List.of(rule));
		Map<String, Object> encoded = specification.toMap();
		PolicyDefinition definition = new PolicyDefinition("policy-1", "Report policy",
				PolicyScope.tenantApplication("tenant-1", "reporting"), 10, PolicyEffect.ALLOW, encoded);
		assertThrows(UnsupportedOperationException.class, () -> encoded.put("extra", "mutated"));

		PolicySpecification parsed = PolicySpecification.from(definition);
		assertEquals(List.of(rule), parsed.rules());
		assertEquals(rule, parsed.rules().get(0));
		assertFalse(definition.specification().containsKey("extra"));
		assertThrows(UnsupportedOperationException.class, () -> parsed.rules().add(rule));
		assertThrows(UnsupportedOperationException.class, () -> parsed.toMap().put("x", "y"));
		@SuppressWarnings("unchecked")
		List<Object> encodedRules = (List<Object>) specification.toMap().get("rules");
		assertThrows(UnsupportedOperationException.class, () -> encodedRules.add("x"));
		assertFalse(specification.toString().contains("department"));
		assertFalse(rule.toString().contains("report-1"));
		assertFalse(rule.toString().contains("report:read"));
	}

	@Test
	void conditionsEvaluateAllSupportedOperatorsAndRejectInvalidTypes() {
		assertTrue(PolicyAttributeCondition.equals("score", 5).testValue(5L));
		assertTrue(PolicyAttributeCondition.equals("score", new BigDecimal("5.00")).testValue(5));
		assertTrue(PolicyAttributeCondition.notEquals("status", "closed").testValue("open"));
		assertTrue(PolicyAttributeCondition.in("team", List.of("a", "b")).testValue("b"));
		assertFalse(PolicyAttributeCondition.in("team", List.of("a", "b")).testValue("c"));
		assertTrue(PolicyAttributeCondition.notIn("team", List.of("a", "b")).testValue("c"));
		assertTrue(PolicyAttributeCondition.contains("text", "needle").testValue("hayneedle"));
		assertTrue(PolicyAttributeCondition.contains("roles", "ADMIN").testValue(Set.of("USER", "ADMIN")));
		assertTrue(PolicyAttributeCondition.startsWith("subject", "ali").testValue("alice"));
		assertTrue(PolicyAttributeCondition.endsWith("subject", "ice").testValue("alice"));
		assertTrue(PolicyAttributeCondition.greaterThan("score", 5).testValue(6));
		assertTrue(PolicyAttributeCondition.greaterThanOrEqual("score", 5).testValue(5));
		assertTrue(PolicyAttributeCondition.lessThan("score", 5).testValue(4));
		assertTrue(PolicyAttributeCondition.lessThanOrEqual("score", 5).testValue(5));
		assertTrue(PolicyAttributeCondition.before("time", NOW).testValue(NOW.minusSeconds(1)));
		assertTrue(PolicyAttributeCondition.after("time", NOW).testValue(NOW.plusSeconds(1)));
		assertTrue(PolicyAttributeCondition.between("score", 1, 10).testValue(5));
		assertTrue(PolicyAttributeCondition.between("time", NOW.minusSeconds(1), NOW.plusSeconds(1))
			.testValue(NOW));
		assertTrue(PolicyAttributeCondition.exists("subject").testValue("alice"));

		assertThrows(IllegalArgumentException.class,
				() -> PolicyAttributeCondition.greaterThan("score", 5).testValue("not-a-number"));
		assertThrows(IllegalArgumentException.class,
				() -> PolicyAttributeCondition.startsWith("subject", "a").testValue(5));
		assertThrows(IllegalArgumentException.class,
				() -> PolicyAttributeCondition.contains("text", "a").testValue(5));
		assertThrows(IllegalArgumentException.class,
				() -> PolicyAttributeCondition.before("time", NOW).testValue(5));
		assertThrows(IllegalArgumentException.class,
				() -> PolicyAttributeCondition.between("score", 1, 10).testValue("not-a-number"));
	}

	@Test
	void conditionsParseOperandFormsAndRejectMalformedDefinitions() {
		PolicyAttributeCondition parsedInstant = PolicyAttributeCondition.fromMap(
				Map.of("attribute", "time.now", "operator", "BEFORE", "operands",
						List.of("2026-12-24T10:00:00Z")),
				"condition");
		assertEquals(Instant.parse("2026-12-24T10:00:00Z"), parsedInstant.operands().get(0));

		List<Map<String, Object>> badConditions = List.of(
				Map.of("attribute", " ", "operator", "EQUALS", "operands", List.of("x")),
				Map.of("attribute", "x", "operator", "UNKNOWN", "operands", List.of("x")),
				Map.of("attribute", "x", "operator", "EQUALS", "operands", List.of()),
				Map.of("attribute", "x", "operator", "BETWEEN", "operands", List.of(1)),
				Map.of("attribute", "x", "operator", "BEFORE", "operands", List.of("not-an-instant")),
				Map.of("attribute", "x", "operator", "BETWEEN", "operands", List.of("not-a-date", 1)),
				Map.of("attribute", "x", "operator", "IN", "operands", List.of("not-a-list")),
				Map.of("attribute", "x", "operator", "STARTS_WITH", "operands", List.of(5)),
				Map.of("attribute", "x", "operator", "GREATER_THAN", "operands", List.of("not-a-number")),
				Map.of("attribute", "x", "operator", "EQUALS", "operands", List.of(new Object())),
				Map.of("attribute", "x", "operator", "EQUALS", "operands", List.of("x"), "extra", "value"));
		for (Map<String, Object> bad : badConditions) {
			PolicyValidationException failure = assertThrows(PolicyValidationException.class,
					() -> PolicyAttributeCondition.fromMap(bad, "condition"));
			assertEquals(PolicyReasonCodes.POLICY_INVALID, failure.reasonCode());
			assertFalse(failure.getMessage().contains("not-an-instant"));
			assertFalse(failure.getMessage().contains("not-a-number"));
		}
		assertThrows(IllegalArgumentException.class, () -> PolicyAttributeCondition.of(
				PolicyAttributeOperator.EQUALS, "x", "a", "b"));
		assertThrows(IllegalArgumentException.class, () -> PolicyAttributeCondition.of(
				PolicyAttributeOperator.BEFORE, "time", "not-an-instant"));
		assertThrows(NullPointerException.class, () -> PolicyAttributeCondition.equals(null, "x"));
	}

	@Test
	void ruleValidationRejectsAmbiguousOrUnsupportedDefinitions() {
		assertThrows(IllegalArgumentException.class, () -> PolicyRule.builder().build());
		assertThrows(IllegalArgumentException.class,
				() -> PolicyRule.builder().resourceId("id-without-type").build());
		assertThrows(IllegalArgumentException.class, () -> PolicyRule.builder().permission(" ").build());
		assertThrows(IllegalArgumentException.class, () -> PolicyRule.builder().role(" ").build());
		assertThrows(IllegalArgumentException.class, () -> PolicyRule.builder()
			.roles(java.util.stream.IntStream.range(0, 65).mapToObj(index -> "ROLE-" + index).toList())
			.build());
		assertThrows(NullPointerException.class, () -> PolicyRule.builder().roles(null));
		assertEquals(1, PolicyRule.builder().role("A").role("A").build().roles().size());
		assertEquals(2, PolicyRule.builder().roles(List.of("A", "B")).build().roles().size());
		assertThrows(UnsupportedOperationException.class,
				() -> PolicyRule.builder().role("A").build().roles().add("B"));
	}

	@Test
	void specificationRejectsUnknownFieldsAndMalformedRules() {
		Map<String, Object> unknownField = new LinkedHashMap<>();
		unknownField.put("rules", List.of(Map.of("permission", "p")));
		unknownField.put("extra", "value");
		assertInvalid(() -> PolicySpecification.parse(unknownField));

		assertInvalid(() -> PolicySpecification.parse(null));
		assertInvalid(() -> PolicySpecification.parse(Map.of()));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules", List.of())));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules", "not-a-list")));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules", List.of("not-a-map"))));
		Map<String, Object> unknownRuleField = new LinkedHashMap<>();
		unknownRuleField.put("permission", "p");
		unknownRuleField.put("extra", "value");
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules", List.of(unknownRuleField))));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules",
				List.of(Map.of("resourceId", "orphan")))));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules",
				List.of(Map.of("roles", List.of())))));
		assertInvalid(() -> PolicySpecification.parse(Map.of("rules",
				List.of(Map.of("conditions", List.of(Map.of("attribute", "x", "operator", "EQUALS",
						"operands", List.of("y")), "extra", "value"))))));
		List<PolicyRule> tooManyRules = new ArrayList<>(Collections.nCopies(257,
				PolicyRule.builder().permission("p").build()));
		assertInvalid(() -> PolicySpecification.of(tooManyRules));
		assertInvalid(() -> PolicySpecification.of(List.of()));
		List<PolicyRule> nullRule = new ArrayList<>();
		nullRule.add(null);
		assertInvalid(() -> PolicySpecification.of(nullRule));
	}

	@Test
	void exceptionsExposeSafeReasonCodesAndRejectUnsafeText() {
		PolicyValidationException validation = new PolicyValidationException(
				PolicyReasonCodes.POLICY_INVALID, "specification is invalid");
		assertEquals(PolicyReasonCodes.POLICY_INVALID, validation.reasonCode());
		assertEquals("specification is invalid", validation.getMessage());
		assertThrows(IllegalArgumentException.class,
				() -> new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID, "line\nbreak"));
		assertThrows(IllegalArgumentException.class,
				() -> new PolicyValidationException(" ", "message"));
		assertThrows(NullPointerException.class,
				() -> new PolicyLifecycleException(null, "message"));
		assertThrows(IllegalArgumentException.class,
				() -> new PolicyLifecycleException(PolicyReasonCodes.POLICY_STORAGE_FAILED, " "));
		Collection<String> reasonCodes = List.of(PolicyReasonCodes.POLICY_INVALID,
				PolicyReasonCodes.POLICY_NOT_APPLICABLE, PolicyReasonCodes.POLICY_ALLOWED,
				PolicyReasonCodes.POLICY_DENIED, PolicyReasonCodes.POLICY_ATTRIBUTE_MISSING,
				PolicyReasonCodes.POLICY_ATTRIBUTE_INVALID, PolicyReasonCodes.POLICY_STORAGE_FAILED,
				PolicyReasonCodes.POLICY_EVALUATION_FAILED, PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE,
				PolicyReasonCodes.POLICY_ALREADY_EXISTS, PolicyReasonCodes.POLICY_NOT_FOUND);
		assertEquals(reasonCodes.size(), Set.copyOf(reasonCodes).size());
		for (String reasonCode : reasonCodes) {
			assertTrue(reasonCode.startsWith("POLICY_"));
		}
	}

	private static void assertInvalid(org.junit.jupiter.api.function.Executable executable) {
		PolicyValidationException failure = assertThrows(PolicyValidationException.class, executable);
		assertEquals(PolicyReasonCodes.POLICY_INVALID, failure.reasonCode());
	}

}
