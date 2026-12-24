package com.shvmpk.sudarshan.abac;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.abac.attribute.AbacAttributeCategory;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolutionException;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolver;
import com.shvmpk.sudarshan.abac.attribute.AbacBuiltInAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacResolvedAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacValueType;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeResolver;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies ABAC contributor evaluation: built-in and custom attributes, time
 * and ownership conditions, missing/invalid/provider failures, tenant scoping,
 * custom evaluators, and composition with deny-by-default coordination.
 */
class AbacAuthorizationContributorTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	private static final CorrelationId CORRELATION_ID = new CorrelationId("corr-123");

	@Test
	void abstainsWithoutRequirementsAndAllowsWhenAllConditionsMatch() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> true));
		AuthenticationContext principal = managerPrincipal("alice", "manager");

		AuthorizationDecision noRequirement = contributor.evaluate(
				requestBuilder(principal).build());
		assertTrue(noRequirement.isAbstained());
		assertEquals(List.of(AbacReasonCodes.REQUIREMENT_NOT_APPLICABLE), noRequirement.reasonCodes());

		AuthorizationRequest.Builder builder = requestBuilder(principal);
		AbacAuthorizationAttributes.require(builder,
				AbacCondition.equalsAttribute(AbacBuiltInAttributes.USER_SUBJECT, "alice"),
				AbacCondition.notEquals(AbacBuiltInAttributes.USER_SUBJECT, "bob"),
				AbacCondition.notEquals(AbacBuiltInAttributes.USER_DESIGNATION, "intern"),
				AbacCondition.in(AbacBuiltInAttributes.USER_SUBJECT, List.of("alice", "bob")),
				AbacCondition.notIn(AbacBuiltInAttributes.USER_SUBJECT, List.of("mallory")),
				AbacCondition.contains(AbacBuiltInAttributes.USER_GROUPS, "FINANCE"),
				AbacCondition.startsWith(AbacBuiltInAttributes.USER_SUBJECT, "ali"),
				AbacCondition.endsWith(AbacBuiltInAttributes.USER_SUBJECT, "ice"),
				AbacCondition.greaterThan("resource.riskRating", 5),
				AbacCondition.greaterThanOrEqual("resource.riskRating", 7),
				AbacCondition.lessThan("resource.riskRating", 10),
				AbacCondition.lessThanOrEqual("resource.riskRating", 7),
				AbacCondition.between("resource.riskRating", 5, 9),
				AbacCondition.equals("environment.region", "eu"),
				AbacCondition.before(AbacBuiltInAttributes.TIME_NOW, NOW.plusSeconds(1)),
				AbacCondition.after(AbacBuiltInAttributes.TIME_NOW, NOW.minusSeconds(1)),
				AbacCondition.between(AbacBuiltInAttributes.TIME_NOW, NOW.minusSeconds(1),
						NOW.plusSeconds(1)),
				AbacCondition.exists(AbacBuiltInAttributes.TIME_NOW),
				AbacCondition.equals(AbacBuiltInAttributes.OWNERSHIP_OWNED, true),
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT,
						"employee.department"),
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_ORGANIZATION,
						"employee.organization"),
				AbacCondition.inAttribute(AbacBuiltInAttributes.USER_SUBJECT, "request.allowedSubjects"),
				AbacCondition.notInAttribute(AbacBuiltInAttributes.USER_SUBJECT, "request.deniedSubjects"),
				AbacCondition.containsAttribute(AbacBuiltInAttributes.USER_ROLES, "request.requiredRole"),
				AbacCondition.beforeAttribute(AbacBuiltInAttributes.TIME_NOW, "request.expiresAt"),
				AbacCondition.afterAttribute(AbacBuiltInAttributes.TIME_NOW, "request.startsAt"));
		AuthorizationDecision allowed = contributor.evaluate(builder.build());

		assertTrue(allowed.isAllowed(), allowed::toString);
		assertEquals(List.of(AbacReasonCodes.REQUIREMENT_SATISFIED), allowed.reasonCodes());
	}

	@Test
	void managerDepartmentOrganizationExampleCombinesWithPermissions() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AbacAuthorizationContributor abac = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> true));
		AuthorizationContributor permissionDecision = request -> {
			if (request.requiredPermissions().isEmpty()) {
				return AuthorizationDecision.abstain("PERMISSION_REQUIREMENT_NOT_APPLICABLE");
			}
			return request.requiredPermissions().contains(Permission.of("EMPLOYEE_READ"))
					? AuthorizationDecision.allow("PERMISSION_MATCHED")
					: AuthorizationDecision.deny("PERMISSION_REQUIRED_MISSING");
		};
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(permissionDecision, abac));

		AuthorizationDecision allowed = coordinator.authorize(
				managerRequest(managerPrincipal("manager-1", "manager"), "sales", "acme",
						Permission.of("EMPLOYEE_READ")));
		assertTrue(allowed.isAllowed());
		assertTrue(allowed.reasonCodes().contains("PERMISSION_MATCHED"));
		assertTrue(allowed.reasonCodes().contains(AbacReasonCodes.REQUIREMENT_SATISFIED));

		AuthorizationDecision otherDepartment = coordinator.authorize(
				managerRequest(managerPrincipal("manager-1", "manager"), "engineering", "acme",
						Permission.of("EMPLOYEE_READ")));
		assertTrue(otherDepartment.isDenied());
		assertTrue(otherDepartment.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

		AuthorizationDecision otherOrganization = coordinator.authorize(
				managerRequest(managerPrincipal("manager-1", "manager"), "sales", "other-org",
						Permission.of("EMPLOYEE_READ")));
		assertTrue(otherOrganization.isDenied());
		assertTrue(otherOrganization.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

		AuthorizationDecision notManager = coordinator.authorize(
				managerRequest(managerPrincipal("employee-1", "engineer"), "sales", "acme",
						Permission.of("EMPLOYEE_READ")));
		assertTrue(notManager.isDenied());
		assertTrue(notManager.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

		AuthorizationDecision missingPermission = coordinator.authorize(
				managerRequest(managerPrincipal("manager-1", "manager"), "sales", "acme",
						Permission.of("EMPLOYEE_EXPORT")));
		assertTrue(missingPermission.isDenied());
		assertTrue(missingPermission.reasonCodes().contains("PERMISSION_REQUIRED_MISSING"));
		assertFalse(missingPermission.reasonCodes().contains(AbacReasonCodes.REQUIREMENT_SATISFIED));
	}

	@Test
	void deniesOnFailedConditionsMissingAttributesAndInvalidValues() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		DefaultAbacAttributeResolver resolver = resolver(registry, candidate -> Map.of("risk", 7),
				candidate -> true);
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(resolver);
		AuthenticationContext principal = managerPrincipal("manager-1", "manager");

		AuthorizationRequest failed = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equalsAttribute(AbacBuiltInAttributes.USER_SUBJECT, "mallory")))));
		AuthorizationDecision failedDecision = contributor.evaluate(failed);
		assertTrue(failedDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), failedDecision.reasonCodes());

		AuthorizationRequest missing = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals("resource.unregistered", "value")))));
		AuthorizationDecision missingDecision = contributor.evaluate(missing);
		assertTrue(missingDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), missingDecision.reasonCodes());

		AuthorizationRequest missingAttributeNotEquals = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.notEquals("resource.unregistered", "value")))));
		AuthorizationDecision missingNotEqualsDecision = contributor.evaluate(missingAttributeNotEquals);
		assertTrue(missingNotEqualsDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), missingNotEqualsDecision.reasonCodes());

		AuthorizationRequest missingOperand = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(AbacCondition.equalsToAttribute(
						AbacBuiltInAttributes.USER_DEPARTMENT, "resource.unregistered")))));
		AuthorizationDecision missingOperandDecision = contributor.evaluate(missingOperand);
		assertTrue(missingOperandDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), missingOperandDecision.reasonCodes());

		AuthorizationRequest existsMissing = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.exists("resource.unregistered")))));
		AuthorizationDecision existsMissingDecision = contributor.evaluate(existsMissing);
		assertTrue(existsMissingDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED),
				existsMissingDecision.reasonCodes());

		AuthorizationRequest invalidNumber = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).attribute("riskRating", "high").build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.greaterThan("resource.riskRating", 5)))));
		AuthorizationDecision invalidNumberDecision = contributor.evaluate(invalidNumber);
		assertTrue(invalidNumberDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID), invalidNumberDecision.reasonCodes());

		AuthorizationRequest invalidContainment = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.contains(AbacBuiltInAttributes.USER_SUBJECT, 7)))));
		AuthorizationDecision invalidContainmentDecision = contributor.evaluate(invalidContainment);
		assertTrue(invalidContainmentDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID),
				invalidContainmentDecision.reasonCodes());

		AuthorizationRequest invalidNumericType = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.greaterThan(AbacBuiltInAttributes.USER_SUBJECT, 1)))));
		AuthorizationDecision invalidNumericDecision = contributor.evaluate(invalidNumericType);
		assertTrue(invalidNumericDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID), invalidNumericDecision.reasonCodes());

		AuthorizationRequest invalidMembershipOperand = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(AbacCondition.of(AbacOperator.IN,
						AbacBuiltInAttributes.USER_SUBJECT, AbacOperand.literal("not-a-collection"))))));
		AuthorizationDecision invalidMembershipDecision = contributor.evaluate(invalidMembershipOperand);
		assertTrue(invalidMembershipDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID),
				invalidMembershipDecision.reasonCodes());

		AuthorizationRequest invalidInstantOperand = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(AbacCondition.of(AbacOperator.BEFORE,
						AbacBuiltInAttributes.TIME_NOW, AbacOperand.literal("not-an-instant"))))));
		AuthorizationDecision invalidInstantDecision = contributor.evaluate(invalidInstantOperand);
		assertTrue(invalidInstantDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID), invalidInstantDecision.reasonCodes());
	}

	@Test
	void evaluatesTimeConditionsWithInjectedClock() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(
				new DefaultAbacAttributeResolver(registry, List.of(), null, CLOCK, AbacEnvironment.empty()));
		AuthenticationContext principal = managerPrincipal("manager-1", "manager");
		AuthorizationRequest.Builder builder = requestBuilder(principal);
		AbacAuthorizationAttributes.require(builder,
				AbacCondition.before(AbacBuiltInAttributes.TIME_NOW, NOW.plusSeconds(60)),
				AbacCondition.after(AbacBuiltInAttributes.TIME_NOW, NOW.minusSeconds(60)),
				AbacCondition.between(AbacBuiltInAttributes.TIME_NOW, NOW, NOW.plusSeconds(60)));

		AuthorizationDecision allowed = contributor.evaluate(builder.build());
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(AbacReasonCodes.REQUIREMENT_SATISFIED), allowed.reasonCodes());

		AuthorizationRequest atBoundary = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.after(AbacBuiltInAttributes.TIME_NOW, NOW)))));
		AuthorizationDecision boundaryDecision = contributor.evaluate(atBoundary);
		assertTrue(boundaryDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), boundaryDecision.reasonCodes());

		AuthorizationRequest beforeBoundary = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.before(AbacBuiltInAttributes.TIME_NOW, NOW)))));
		assertTrue(contributor.evaluate(beforeBoundary).isDenied());

		AuthorizationRequest outsideWindow = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.between(AbacBuiltInAttributes.TIME_NOW, NOW.plusSeconds(1),
								NOW.plusSeconds(60))))));
		AuthorizationDecision outsideDecision = contributor.evaluate(outsideWindow);
		assertTrue(outsideDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), outsideDecision.reasonCodes());
	}

	@Test
	void evaluatesOwnershipAndDeniesOnMissingOrFailingResolver() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AuthorizationRequest request = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(managerPrincipal("manager-1", "manager")).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals(AbacBuiltInAttributes.OWNERSHIP_OWNED, true)))));

		assertTrue(new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> true)).evaluate(request)
			.isAllowed());
		AuthorizationDecision notOwner = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> false)).evaluate(request);
		assertTrue(notOwner.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), notOwner.reasonCodes());

		AuthorizationDecision failing = new AbacAuthorizationContributor(resolver(registry,
				candidate -> Map.of("risk", 7), candidate -> {
					throw new IllegalStateException("ownership-secret-detail");
				})).evaluate(request);
		assertTrue(failing.isDenied());
		assertEquals(List.of(AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED), failing.reasonCodes());
		assertFalse(failing.reasonCodes().toString().contains("ownership-secret-detail"));

		AuthorizationDecision absent = new AbacAuthorizationContributor(
				new DefaultAbacAttributeResolver(registry)).evaluate(request);
		assertTrue(absent.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), absent.reasonCodes());
	}

	@Test
	void deniesOnCustomProviderFailuresMissingProviderAndSanitizesResolutionFailures() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AuthorizationRequest request = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(managerPrincipal("manager-1", "manager")).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.greaterThan("custom.risk", 5)))));

		AbacAuthorizationContributor missingProvider = new AbacAuthorizationContributor(
				resolver(registry, null, candidate -> true));
		AuthorizationDecision missingDecision = missingProvider.evaluate(request);
		assertTrue(missingDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), missingDecision.reasonCodes());

		AttributeProvider throwing = candidate -> {
			throw new IllegalStateException("provider-secret-detail");
		};
		AuthorizationDecision throwingDecision = new AbacAuthorizationContributor(
				resolver(registry, throwing, candidate -> true)).evaluate(request);
		assertTrue(throwingDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.PROVIDER_FAILED), throwingDecision.reasonCodes());
		assertFalse(throwingDecision.reasonCodes().toString().contains("provider-secret-detail"));

		AuthorizationDecision nullMapDecision = new AbacAuthorizationContributor(
				resolver(registry, candidate -> null, candidate -> true)).evaluate(request);
		assertTrue(nullMapDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.PROVIDER_FAILED), nullMapDecision.reasonCodes());

		Map<String, Object> nullValue = new HashMap<>();
		nullValue.put("risk", null);
		AuthorizationDecision nullValueDecision = new AbacAuthorizationContributor(
				resolver(registry, candidate -> nullValue, candidate -> true)).evaluate(request);
		assertTrue(nullValueDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.PROVIDER_FAILED), nullValueDecision.reasonCodes());

		AuthorizationDecision invalidProviderValue = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", "high"), candidate -> true)).evaluate(request);
		assertTrue(invalidProviderValue.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID), invalidProviderValue.reasonCodes());

		AbacAuthorizationContributor throwingResolver = new AbacAuthorizationContributor(candidate -> {
			throw new IllegalStateException("resolver-secret-detail");
		});
		AuthorizationDecision resolverFailed = throwingResolver.evaluate(request);
		assertTrue(resolverFailed.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED), resolverFailed.reasonCodes());

		AbacAuthorizationContributor nullResolver = new AbacAuthorizationContributor(candidate -> null);
		AuthorizationDecision nullResolved = nullResolver.evaluate(request);
		assertTrue(nullResolved.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED), nullResolved.reasonCodes());

		AbacAuthorizationContributor unknownReasonResolver = new AbacAuthorizationContributor(candidate -> {
			throw new AbacAttributeResolutionException("RAW_SECRET_REASON");
		});
		AuthorizationDecision sanitized = unknownReasonResolver.evaluate(request);
		assertTrue(sanitized.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED), sanitized.reasonCodes());
		assertFalse(sanitized.reasonCodes().contains("RAW_SECRET_REASON"));

		AbacAuthorizationContributor invalidReasonResolver = new AbacAuthorizationContributor(candidate -> {
			throw new AbacAttributeResolutionException(AbacReasonCodes.ATTRIBUTE_INVALID);
		});
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_INVALID),
				invalidReasonResolver.evaluate(request).reasonCodes());

		AuthorizationRequest malformed = AuthorizationRequest.builder(
				managerPrincipal("manager-1", "manager"), Resource.of("employee-record"), Action.of("READ"))
			.attribute(AbacAuthorizationAttributes.REQUIREMENTS, "not-a-requirement-list")
			.build();
		AuthorizationDecision malformedDecision = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> true)).evaluate(malformed);
		assertTrue(malformedDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.EVALUATION_FAILED), malformedDecision.reasonCodes());

		AuthorizationRequest malformedElement = AuthorizationRequest.builder(
				managerPrincipal("manager-1", "manager"), Resource.of("employee-record"), Action.of("READ"))
			.attribute(AbacAuthorizationAttributes.REQUIREMENTS, List.of("invalid"))
			.build();
		AuthorizationDecision malformedElementDecision = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 7), candidate -> true))
			.evaluate(malformedElement);
		assertTrue(malformedElementDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.EVALUATION_FAILED),
				malformedElementDecision.reasonCodes());
	}

	@Test
	void customEvaluatorsEvaluateCustomConditionsAndFailClosed() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		AbacAuthorizationContributor base = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 8), candidate -> true));
		AtomicReference<AuthorizationRequest> evaluatedRequest = new AtomicReference<>();
		AbacConditionEvaluator riskEvaluator = new AbacConditionEvaluator() {
			@Override
			public String type() {
				return "risk-at-least";
			}

			@Override
			public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
				evaluatedRequest.set(context.request());
				Number minimum = (Number) condition.parameters().get("min");
				Number risk = (Number) context.findAttribute("custom.risk").orElse(null);
				return risk != null && minimum != null && risk.doubleValue() >= minimum.doubleValue();
			}
		};
		AbacConditionEvaluator failingEvaluator = new AbacConditionEvaluator() {
			@Override
			public String type() {
				return "explode";
			}

			@Override
			public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
				throw new IllegalStateException("evaluator-secret-detail");
			}
		};
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(
				resolver(registry, candidate -> Map.of("risk", 8), candidate -> true),
				List.of(riskEvaluator, failingEvaluator));
		AuthenticationContext principal = managerPrincipal("manager-1", "manager");

		AuthorizationRequest.Builder allowedBuilder = requestBuilder(principal);
		AbacAuthorizationAttributes.require(allowedBuilder,
				AbacCondition.custom("risk-at-least", Map.of("min", 7)),
				AbacCondition.equals(AbacBuiltInAttributes.USER_SUBJECT, "manager-1"));
		AuthorizationRequest allowedRequest = allowedBuilder.build();
		AuthorizationDecision allowed = contributor.evaluate(allowedRequest);
		assertTrue(allowed.isAllowed(), allowed::toString);
		assertEquals(List.of(AbacReasonCodes.REQUIREMENT_SATISFIED), allowed.reasonCodes());
		assertEquals(allowedRequest, evaluatedRequest.get());

		AuthorizationRequest tooRisky = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.custom("risk-at-least", Map.of("min", 9))))));
		AuthorizationDecision tooRiskyDecision = contributor.evaluate(tooRisky);
		assertTrue(tooRiskyDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), tooRiskyDecision.reasonCodes());

		AuthorizationRequest unknownEvaluator = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.custom("unknown-type", Map.of("min", 1))))));
		AuthorizationDecision unknownDecision = contributor.evaluate(unknownEvaluator);
		assertTrue(unknownDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.EVALUATOR_UNAVAILABLE), unknownDecision.reasonCodes());

		AbacCondition explodes = AbacCondition.custom("explode", Map.of());
		AuthorizationRequest failingEvaluatorRequest = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(explodes))));
		AuthorizationDecision failedDecision = contributor.evaluate(failingEvaluatorRequest);
		assertTrue(failedDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.EVALUATION_FAILED), failedDecision.reasonCodes());
		assertFalse(failedDecision.reasonCodes().toString().contains("evaluator-secret-detail"));

		AuthorizationDecision missingEvaluator = base.evaluate(AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.custom("risk-at-least", Map.of("min", 7)))))));
		assertTrue(missingEvaluator.isDenied());
		assertEquals(List.of(AbacReasonCodes.EVALUATOR_UNAVAILABLE), missingEvaluator.reasonCodes());
	}

	@Test
	void tenantScopedAttributesUseResolvedTenantAndNeverClientSuppliedValues() {
		DefaultAbacAttributeRegistry registry = standardRegistry();
		registry.map("custom.tenantData", AbacAttributeCategory.CUSTOM, AbacValueType.STRING,
				"tenantData");
		AttributeProvider tenantProvider = candidate -> candidate.tenant()
			.map(tenant -> Map.<String, Object>of("tenantData", tenant.tenantId() + "-data"))
			.orElse(Map.of());
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(
				resolver(registry, tenantProvider, candidate -> true));
		AuthenticationContext principal = managerPrincipal("manager-1", "manager");

		AuthorizationRequest tenantAWithSpoofedValue = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).attribute("tenantData", "tenant-b-data").build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals(AbacBuiltInAttributes.TENANT_ID, "tenant-a"),
						AbacCondition.equals("custom.tenantData", "tenant-a-data")))));
		AuthorizationDecision allowed = contributor.evaluate(tenantAWithSpoofedValue);
		assertTrue(allowed.isAllowed());

		AuthorizationRequest spoofedExpectation = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).attribute("tenantData", "tenant-b-data").build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals("custom.tenantData", "tenant-b-data")))));
		AuthorizationDecision spoofDenied = contributor.evaluate(spoofedExpectation);
		assertTrue(spoofDenied.isDenied());
		assertEquals(List.of(AbacReasonCodes.CONDITION_NOT_SATISFIED), spoofDenied.reasonCodes());

		AuthorizationRequest tenantB = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).tenant(TenantContext.of("tenant-b")).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals(AbacBuiltInAttributes.TENANT_ID, "tenant-b"),
						AbacCondition.equals("custom.tenantData", "tenant-b-data")))));
		assertTrue(contributor.evaluate(tenantB).isAllowed());

		AuthorizationRequest tenantBWrongData = AbacAuthorizationAttributes.withRequirements(
				requestBuilder(principal).tenant(TenantContext.of("tenant-b")).build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals("custom.tenantData", "tenant-a-data")))));
		assertTrue(contributor.evaluate(tenantBWrongData).isDenied());

		AuthorizationRequest noTenant = AbacAuthorizationAttributes.withRequirements(
				AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
						Action.of("READ"))
					.build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals("custom.tenantData", "tenant-a-data")))));
		AuthorizationDecision noTenantDecision = contributor.evaluate(noTenant);
		assertTrue(noTenantDecision.isDenied());
		assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), noTenantDecision.reasonCodes());

		AuthorizationRequest missingTenantCondition = AbacAuthorizationAttributes.withRequirements(
				AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
						Action.of("READ"))
					.build(),
				List.of(new AbacRequirement(List.of(
						AbacCondition.equals(AbacBuiltInAttributes.TENANT_ID, "tenant-a")))));
		assertTrue(contributor.evaluate(missingTenantCondition).isDenied());
	}

	@Test
	void validatesCollaboratorsAndRequiresNonEmptyConditions() {
		assertThrows(NullPointerException.class, () -> new AbacAuthorizationContributor(null));
		assertThrows(NullPointerException.class, () -> new AbacAuthorizationContributor(null, List.of()));
		AbacAttributeResolver resolver = new DefaultAbacAttributeResolver(new DefaultAbacAttributeRegistry());
		assertThrows(NullPointerException.class,
				() -> new AbacAuthorizationContributor(resolver, null));
		assertThrows(NullPointerException.class,
				() -> new AbacAuthorizationContributor(resolver, Arrays.asList((AbacConditionEvaluator) null)));
		AbacConditionEvaluator blankType = new AbacConditionEvaluator() {
			@Override
			public String type() {
				return " ";
			}

			@Override
			public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
				return true;
			}
		};
		assertThrows(IllegalArgumentException.class,
				() -> new AbacAuthorizationContributor(resolver, List.of(blankType)));
		AbacConditionEvaluator duplicateOne = evaluator("same", true);
		AbacConditionEvaluator duplicateTwo = evaluator("same", false);
		assertThrows(IllegalArgumentException.class,
				() -> new AbacAuthorizationContributor(resolver, List.of(duplicateOne, duplicateTwo)));
		AbacAuthorizationContributor contributor = new AbacAuthorizationContributor(resolver);
		assertThrows(NullPointerException.class, () -> contributor.evaluate(null));
		assertThrows(IllegalArgumentException.class, () -> AbacRequirement.allOf(List.of()));
		AbacConditionEvaluator nullType = new AbacConditionEvaluator() {
			@Override
			public String type() {
				return null;
			}

			@Override
			public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
				return false;
			}
		};
		assertThrows(NullPointerException.class,
				() -> new AbacAuthorizationContributor(resolver, List.of(nullType)));
		assertThrows(IllegalArgumentException.class, () -> new AbacAuthorizationContributor(resolver,
				List.of(evaluator("", true))));
	}

	private static AbacConditionEvaluator evaluator(String type, boolean result) {
		return new AbacConditionEvaluator() {
			@Override
			public String type() {
				return type;
			}

			@Override
			public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
				return result;
			}
		};
	}

	private static DefaultAbacAttributeRegistry standardRegistry() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		registry.map("employee.department", AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
				"employee.department");
		registry.map("employee.organization", AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
				"employee.organization");
		registry.map("resource.riskRating", AbacAttributeCategory.RESOURCE, AbacValueType.NUMBER,
				"riskRating");
		registry.map("custom.risk", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "risk");
		registry.map("environment.region", AbacAttributeCategory.ENVIRONMENT, AbacValueType.STRING,
				"region");
		registry.map("request.startsAt", AbacAttributeCategory.REQUEST, AbacValueType.INSTANT,
				"startsAt");
		registry.map("request.expiresAt", AbacAttributeCategory.REQUEST, AbacValueType.INSTANT,
				"expiresAt");
		registry.map("request.allowedSubjects", AbacAttributeCategory.REQUEST, AbacValueType.STRING_SET,
				"allowedSubjects");
		registry.map("request.deniedSubjects", AbacAttributeCategory.REQUEST, AbacValueType.STRING_SET,
				"deniedSubjects");
		registry.map("request.requiredRole", AbacAttributeCategory.REQUEST, AbacValueType.STRING,
				"requiredRole");
		return registry;
	}

	private static DefaultAbacAttributeResolver resolver(AbacAttributeRegistry registry,
			AttributeProvider provider, OwnershipResolver ownershipResolver) {
		List<AttributeProvider> providers = (provider != null) ? List.of(provider) : List.of();
		return new DefaultAbacAttributeResolver(registry, providers, ownershipResolver, CLOCK,
				AbacEnvironment.of(Map.of("region", "eu")));
	}

	private static AuthenticationContext managerPrincipal(String subject, String designation) {
		return AuthenticationContext.builder(subject)
			.issuer("https://issuer.example.test")
			.clientId("hr-console")
			.roles(List.of("MANAGER", "AUDITOR"))
			.groups(List.of("FINANCE", "EMPLOYEES"))
			.attributes(Map.of("department", "sales", "designation", designation, "organization",
					"acme"))
			.build();
	}

	private static AuthorizationRequest managerRequest(AuthenticationContext principal,
			String employeeDepartment, String employeeOrganization, Permission requiredPermission) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", "emp-7"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("hr-app")
			.correlationId(CORRELATION_ID)
			.attribute("employee.department", employeeDepartment)
			.attribute("employee.organization", employeeOrganization)
			.requiredPermission(requiredPermission);
		AbacAuthorizationAttributes.require(builder,
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT,
						"employee.department"),
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_ORGANIZATION,
						"employee.organization"),
				AbacCondition.equals(AbacBuiltInAttributes.USER_DESIGNATION, "manager"));
		return builder.build();
	}

	private static AuthorizationRequest.Builder requestBuilder(AuthenticationContext principal) {
		return AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
				Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("hr-app")
			.correlationId(CORRELATION_ID)
			.attribute("employee.department", "sales")
			.attribute("employee.organization", "acme")
			.attribute("riskRating", 7)
			.attribute("region", "eu")
			.attribute("startsAt", NOW.minusSeconds(60))
			.attribute("expiresAt", NOW.plusSeconds(60))
			.attribute("allowedSubjects", List.of("alice", "bob"))
			.attribute("deniedSubjects", List.of("mallory"))
			.attribute("requiredRole", "MANAGER");
	}

}
