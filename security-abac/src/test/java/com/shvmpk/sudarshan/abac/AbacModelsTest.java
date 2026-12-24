package com.shvmpk.sudarshan.abac;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.abac.attribute.AbacAttributeCategory;
import com.shvmpk.sudarshan.abac.attribute.AbacBuiltInAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacResolvedAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacValueType;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies immutable ABAC operands, conditions, requirements, environments,
 * evaluation contexts, and request attribute helpers.
 */
class AbacModelsTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	@Test
	void environmentFreezesAttributesAndRejectsInvalidInput() {
		Map<String, Object> mutable = new LinkedHashMap<>();
		mutable.put("region", "eu");
		List<Object> nested = new ArrayList<>();
		nested.add("prod");
		mutable.put("tags", nested);
		AbacEnvironment environment = AbacEnvironment.of(mutable);

		mutable.put("region", "us");
		nested.add("mutated");
		assertEquals("eu", environment.find("region").orElseThrow());
		assertEquals(List.of("prod"), environment.asMap().get("tags"));
		assertTrue(AbacEnvironment.empty().asMap().isEmpty());
		assertThrows(UnsupportedOperationException.class, () -> environment.asMap().clear());
		assertThrows(NullPointerException.class, () -> AbacEnvironment.of(null));
		assertThrows(NullPointerException.class, () -> environment.find(null));
		Map<String, Object> nullValue = new HashMap<>();
		nullValue.put("region", null);
		assertThrows(NullPointerException.class, () -> AbacEnvironment.of(nullValue));
	}

	@Test
	void operandsAndConditionsExposeImmutableOperatorsAndCrossAttributeReferences() {
		AbacOperand.AttributeOperand attribute = AbacOperand.attribute(AbacBuiltInAttributes.USER_DEPARTMENT);
		assertEquals(AbacBuiltInAttributes.USER_DEPARTMENT, attribute.name());
		assertEquals("AttributeOperand[name=user.department]", attribute.toString());

		Set<Object> literalSet = new LinkedHashSet<>(List.of("MANAGER", Map.of("level", 2)));
		AbacOperand.LiteralOperand literal = AbacOperand.literal(literalSet);
		literalSet.clear();
		@SuppressWarnings("unchecked")
		Set<Object> frozenSet = (Set<Object>) literal.value();
		assertEquals(Set.of("MANAGER", Map.of("level", 2)), frozenSet);
		assertThrows(UnsupportedOperationException.class, frozenSet::clear);
		assertTrue(literal.toString().startsWith("LiteralOperand[type="));

		AbacCondition equals = AbacCondition.equalsAttribute("user.subject", "alice");
		assertEquals(AbacOperator.EQUALS, equals.operator().orElseThrow());
		assertEquals("user.subject", equals.attribute().orElseThrow());
		assertFalse(equals.isCustom());
		assertTrue(equals.customType().isEmpty());
		assertTrue(equals.parameters().isEmpty());
		assertEquals(1, equals.operands().size());
		AbacCondition same = AbacCondition.equalsAttribute("user.subject", "alice");
		assertEquals(equals, same);
		assertEquals(equals.hashCode(), same.hashCode());
		assertNotEquals(equals, AbacCondition.notEquals("user.subject", "alice"));

		AbacCondition crossAttribute = AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT,
				"employee.department");
		assertTrue(crossAttribute.operands().get(0) instanceof AbacOperand.AttributeOperand);
		assertEquals(AbacCondition.inAttribute("user.subject", "allowedSubjects").operator().orElseThrow(),
				AbacOperator.IN);
		assertEquals(AbacOperator.NOT_IN,
				AbacCondition.notInAttribute("user.subject", "deniedSubjects").operator().orElseThrow());
		assertEquals(AbacOperator.CONTAINS,
				AbacCondition.containsAttribute("user.roles", "requiredRole").operator().orElseThrow());
		assertEquals(AbacOperator.BEFORE,
				AbacCondition.beforeAttribute(AbacBuiltInAttributes.TIME_NOW, "expiresAt").operator().orElseThrow());
		assertEquals(AbacOperator.AFTER,
				AbacCondition.afterAttribute(AbacBuiltInAttributes.TIME_NOW, "startsAt").operator().orElseThrow());

		AbacCondition custom = AbacCondition.custom("approval", Map.of("threshold", 2));
		assertTrue(custom.isCustom());
		assertEquals("approval", custom.customType().orElseThrow());
		assertEquals(Map.of("threshold", 2), custom.parameters());
		assertTrue(custom.operator().isEmpty());
		assertTrue(custom.attribute().isEmpty());
		assertTrue(custom.operands().isEmpty());
		assertEquals(custom, AbacCondition.custom("approval", Map.of("threshold", 2)));
		assertNotEquals(custom, AbacCondition.custom("approval", Map.of("threshold", 3)));
		assertTrue(custom.toString().contains("approval"));
	}

	@Test
	void conditionFactoriesValidateOperatorsOperandsAndLiteralParameters() {
		assertEquals(0, AbacOperator.EXISTS.operandCount());
		assertEquals(2, AbacOperator.BETWEEN.operandCount());
		assertEquals(1, AbacOperator.EQUALS.operandCount());

		assertThrows(NullPointerException.class, () -> AbacOperand.attribute(null));
		assertThrows(IllegalArgumentException.class, () -> AbacOperand.attribute(" "));
		assertThrows(IllegalArgumentException.class, () -> AbacOperand.attribute("bad name"));
		assertThrows(NullPointerException.class, () -> AbacOperand.literal(null));

		assertThrows(NullPointerException.class,
				() -> AbacCondition.of(null, "user.subject", AbacOperand.literal("alice")));
		assertThrows(NullPointerException.class,
				() -> AbacCondition.of(AbacOperator.EQUALS, null, AbacOperand.literal("alice")));
		assertThrows(IllegalArgumentException.class,
				() -> AbacCondition.of(AbacOperator.EQUALS, "user.subject", AbacOperand.literal("alice"),
						AbacOperand.literal("bob")));
		assertThrows(IllegalArgumentException.class,
				() -> AbacCondition.of(AbacOperator.EXISTS, "user.subject", AbacOperand.literal("alice")));
		assertThrows(IllegalArgumentException.class,
				() -> AbacCondition.of(AbacOperator.BETWEEN, "time.now", AbacOperand.literal(NOW)));
		assertThrows(NullPointerException.class,
				() -> AbacCondition.of(AbacOperator.EQUALS, "user.subject", AbacOperand.literal("alice"), null));
		assertThrows(NullPointerException.class, () -> AbacCondition.of(AbacOperator.EQUALS, "user.subject",
				(AbacOperand[]) null));
		assertThrows(NullPointerException.class,
				() -> AbacCondition.of(AbacOperator.EQUALS, "user.subject", (List<AbacOperand>) null));

		assertThrows(NullPointerException.class, () -> AbacCondition.equalsAttribute("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.equalsToAttribute("user.subject", null));
		assertThrows(IllegalArgumentException.class, () -> AbacCondition.equalsToAttribute("user.subject", " "));
		assertThrows(NullPointerException.class, () -> AbacCondition.notEquals("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.in("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.notIn("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.contains("user.roles", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.startsWith("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.endsWith("user.subject", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.greaterThan("risk", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.greaterThanOrEqual("risk", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.lessThan("risk", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.lessThanOrEqual("risk", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.before("time.now", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.after("time.now", null));
		assertThrows(NullPointerException.class, () -> AbacCondition.between("risk", null, 10));
		assertThrows(NullPointerException.class, () -> AbacCondition.between("risk", 1, null));
		assertThrows(NullPointerException.class, () -> AbacCondition.custom("approval", null));
		assertThrows(IllegalArgumentException.class, () -> AbacCondition.custom(" ", Map.of()));
		assertThrows(IllegalArgumentException.class, () -> AbacCondition.custom("bad type", Map.of()));
		Map<String, Object> nullParameter = new HashMap<>();
		nullParameter.put("threshold", null);
		assertThrows(NullPointerException.class, () -> AbacCondition.custom("approval", nullParameter));
		Map<String, Object> blankParameterKey = new HashMap<>();
		blankParameterKey.put(" ", 1);
		assertThrows(IllegalArgumentException.class, () -> AbacCondition.custom("approval", blankParameterKey));
	}

	@Test
	void requirementsCombineConditionsAndValidateNonEmptyInputs() {
		AbacCondition first = AbacCondition.equalsAttribute("user.subject", "alice");
		AbacCondition second = AbacCondition.exists(AbacBuiltInAttributes.TIME_NOW);
		AbacRequirement requirement = AbacRequirement.allOf(first, second);
		assertEquals(List.of(first, second), requirement.conditions());
		assertThrows(UnsupportedOperationException.class, () -> requirement.conditions().clear());
		assertEquals(requirement, AbacRequirement.allOf(List.of(first, second)));
		assertEquals(requirement.hashCode(), AbacRequirement.allOf(List.of(first, second)).hashCode());
		assertTrue(requirement.toString().contains("conditions=2"));

		assertThrows(NullPointerException.class, () -> new AbacRequirement(null));
		assertThrows(IllegalArgumentException.class, () -> new AbacRequirement(List.of()));
		assertThrows(NullPointerException.class, () -> new AbacRequirement(List.of((AbacCondition) null)));
		assertThrows(NullPointerException.class, () -> AbacRequirement.allOf((AbacCondition[]) null));
		assertThrows(NullPointerException.class, () -> AbacRequirement.allOf((List<AbacCondition>) null));
	}

	@Test
	void authorizationAttributesStoreRequirementsWithoutTrustingMalformedValues() {
		AuthenticationContext principal = AuthenticationContext.builder("alice").role("MANAGER").build();
		AuthorizationRequest base = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("hr-app")
			.correlationId(new CorrelationId("corr-1"))
			.requiredPermission(Permission.of("EMPLOYEE_READ"))
			.attribute("employee.department", "sales")
			.build();
		assertTrue(AbacAuthorizationAttributes.requirements(base).isEmpty());

		AbacRequirement requirement = AbacRequirement.allOf(
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT, "employee.department"));
		AbacRequirement second = AbacRequirement.allOf(
				AbacCondition.equalsAttribute("user.subject", "alice"));
		AuthorizationRequest withRequirements = AbacAuthorizationAttributes.withRequirements(base,
				List.of(requirement));
		assertEquals(List.of(requirement), AbacAuthorizationAttributes.requirements(withRequirements));
		assertEquals(base.principal(), withRequirements.principal());
		assertEquals(base.resource(), withRequirements.resource());
		assertEquals(base.action(), withRequirements.action());
		assertEquals(base.tenant(), withRequirements.tenant());
		assertEquals(base.applicationId(), withRequirements.applicationId());
		assertEquals(base.correlationId(), withRequirements.correlationId());
		assertEquals(base.requiredPermissions(), withRequirements.requiredPermissions());
		assertEquals("sales", withRequirements.attributes().get("employee.department"));
		assertTrue(AbacAuthorizationAttributes.requirements(base).isEmpty());

		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"));
		assertEquals(builder, AbacAuthorizationAttributes.require(builder,
				AbacCondition.equalsAttribute("user.subject", "alice")));
		AuthorizationRequest required = builder.build();
		assertEquals(1, AbacAuthorizationAttributes.requirements(required).size());
		AuthorizationRequest.Builder secondBuilder = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"));
		AbacAuthorizationAttributes.requirements(secondBuilder, List.of(requirement, second));
		assertEquals(List.of(requirement, second),
				AbacAuthorizationAttributes.requirements(secondBuilder.build()));

		assertThrows(NullPointerException.class, () -> AbacAuthorizationAttributes.requirements(null));
		assertThrows(NullPointerException.class,
				() -> AbacAuthorizationAttributes.requirements(builder, null));
		assertThrows(NullPointerException.class, () -> AbacAuthorizationAttributes.require(null));
		assertThrows(NullPointerException.class, () -> AbacAuthorizationAttributes.require(builder,
				(AbacCondition[]) null));
		assertThrows(IllegalArgumentException.class, () -> AbacAuthorizationAttributes.require(builder));
		assertThrows(NullPointerException.class,
				() -> AbacAuthorizationAttributes.withRequirements(null, List.of(requirement)));
		assertThrows(NullPointerException.class,
				() -> AbacAuthorizationAttributes.withRequirements(required, null));
		assertThrows(NullPointerException.class, () -> AbacAuthorizationAttributes.requirements(builder,
				java.util.Arrays.asList((AbacRequirement) null)));

		AuthorizationRequest wrongType = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"))
			.attribute(AbacAuthorizationAttributes.REQUIREMENTS, "invalid")
			.build();
		assertThrows(IllegalArgumentException.class, () -> AbacAuthorizationAttributes.requirements(wrongType));
		AuthorizationRequest wrongElement = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"))
			.attribute(AbacAuthorizationAttributes.REQUIREMENTS, List.of("invalid"))
			.build();
		assertThrows(IllegalArgumentException.class, () -> AbacAuthorizationAttributes.requirements(wrongElement));
	}

	@Test
	void evaluationContextExposesRequestAndResolvedAttributesSafely() {
		AuthenticationContext principal = AuthenticationContext.of("alice");
		AuthorizationRequest request = AuthorizationRequest.of(principal,
				Resource.of("employee-record"), Action.of("READ"));
		AbacResolvedAttributes resolved = new AbacResolvedAttributes(Map.of("user.subject", "alice"));
		AbacEvaluationContext context = new AbacEvaluationContext(request, resolved);

		assertEquals(request, context.request());
		assertEquals(resolved, context.attributes());
		assertEquals("alice", context.findAttribute("user.subject").orElseThrow());
		assertTrue(context.findAttribute("missing").isEmpty());
		assertThrows(NullPointerException.class, () -> new AbacEvaluationContext(null, resolved));
		assertThrows(NullPointerException.class, () -> new AbacEvaluationContext(request, null));
		assertThrows(NullPointerException.class, () -> context.findAttribute(null));

		// Registry and attribute enums remain explicit and non-null.
		assertEquals(12, AbacAttributeCategory.values().length);
		assertEquals(5, AbacValueType.values().length);
	}

}
