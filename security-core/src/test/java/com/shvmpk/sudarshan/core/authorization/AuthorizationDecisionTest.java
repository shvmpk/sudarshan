package com.shvmpk.sudarshan.core.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

class AuthorizationDecisionTest {

	@Test
	void factoriesCreateOutcomesWithDeduplicatedOrderedReasonCodes() {
		AuthorizationDecision allow = AuthorizationDecision.allow("PERMISSION_MATCHED", "ROLE_MATCHED",
				"PERMISSION_MATCHED");
		assertEquals(DecisionOutcome.ALLOW, allow.outcome());
		assertEquals(List.of("PERMISSION_MATCHED", "ROLE_MATCHED"), allow.reasonCodes());
		assertTrue(allow.isAllowed());
		assertFalse(allow.isDenied());
		assertFalse(allow.isAbstained());
		assertThrows(UnsupportedOperationException.class, () -> allow.reasonCodes().add("OTHER"));

		assertEquals(DecisionOutcome.DENY, AuthorizationDecision.deny("ROLE_MISSING").outcome());
		assertTrue(AuthorizationDecision.abstain("NOT_APPLICABLE").isAbstained());
	}

	@Test
	void rejectsMissingAndUnsafeReasonCodes() {
		assertThrows(NullPointerException.class, () -> AuthorizationDecision.deny((String) null));
		assertThrows(NullPointerException.class,
				() -> AuthorizationDecision.allow("ROLE_MATCHED", (String[]) null));
		assertThrows(IllegalArgumentException.class, () -> AuthorizationDecision.allow(List.of()));
		assertThrows(IllegalArgumentException.class, () -> AuthorizationDecision.allow(" "));
		assertThrows(IllegalArgumentException.class, () -> AuthorizationDecision.deny("ROLE MISSING"));
		assertThrows(IllegalArgumentException.class, () -> AuthorizationDecision.abstain("line\nbreak"));
	}

	@Test
	void denyOverridesAllowAndAbstainFromMultipleContributors() {
		List<AuthorizationDecision> decisions = List.of(
				AuthorizationDecision.allow("PERMISSION_MATCHED"),
				AuthorizationDecision.abstain("POLICY_NOT_APPLICABLE"),
				AuthorizationDecision.deny("ROLE_MISSING"),
				AuthorizationDecision.deny("RESOURCE_NOT_OWNED"));

		AuthorizationDecision combined = AuthorizationDecision.combine(decisions);

		assertTrue(combined.isDenied());
		assertEquals(List.of("ROLE_MISSING", "RESOURCE_NOT_OWNED"), combined.reasonCodes());
	}

	@Test
	void explicitAllowRequiresNoDenyAndAllowsWhenOtherContributorsAbstain() {
		AuthorizationDecision combined = AuthorizationDecision.combine(
				AuthorizationDecision.abstain("GROUP_NOT_APPLICABLE"),
				AuthorizationDecision.allow("PERMISSION_MATCHED"),
				AuthorizationDecision.abstain("POLICY_NOT_APPLICABLE"));

		assertTrue(combined.isAllowed());
		assertEquals(List.of("PERMISSION_MATCHED"), combined.reasonCodes());
	}

	@Test
	void multipleAllowsCombineAndDeduplicateReasons() {
		AuthorizationDecision combined = AuthorizationDecision.combine(Arrays.asList(
				AuthorizationDecision.allow("PERMISSION_MATCHED"),
				AuthorizationDecision.allow("OWNERSHIP_MATCHED", "PERMISSION_MATCHED")));

		assertTrue(combined.isAllowed());
		assertEquals(List.of("PERMISSION_MATCHED", "OWNERSHIP_MATCHED"), combined.reasonCodes());
	}

	@Test
	void emptyOrAllAbstainDecisionsAreDeniedByDefault() {
		AuthorizationDecision empty = AuthorizationDecision.combine(List.of());
		AuthorizationDecision abstained = AuthorizationDecision.combine(
				AuthorizationDecision.abstain("ROLE_NOT_APPLICABLE"),
				AuthorizationDecision.abstain("POLICY_NOT_APPLICABLE"));

		assertTrue(empty.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), empty.reasonCodes());
		assertTrue(abstained.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), abstained.reasonCodes());
	}

	@Test
	void combineRejectsNullInputsAndNullContributorDecisions() {
		assertThrows(NullPointerException.class, () -> AuthorizationDecision.combine((List<AuthorizationDecision>) null));
		assertThrows(NullPointerException.class, () -> AuthorizationDecision.combine((AuthorizationDecision[]) null));
		List<AuthorizationDecision> withNull = new ArrayList<>();
		withNull.add(AuthorizationDecision.allow("PERMISSION_MATCHED"));
		withNull.add(null);
		assertThrows(NullPointerException.class, () -> AuthorizationDecision.combine(withNull));
	}

	@Test
	void contributorFunctionalInterfaceEvaluatesRequest() {
		AuthorizationRequest request = AuthorizationRequest.of(
				AuthenticationContext.builder("user-42").role("REPORT_VIEWER").build(),
				Resource.of("report", "annual-2026"),
				Action.of("READ"));

		AuthorizationContributor contributor = candidate -> candidate.requiredPermissions().isEmpty()
				? AuthorizationDecision.abstain(AuthorizationDecision.NOT_APPLICABLE)
				: AuthorizationDecision.allow("PERMISSION_MATCHED");

		assertTrue(contributor.evaluate(request).isAbstained());
		assertTrue(AuthorizationDecision.combine(contributor.evaluate(request)).isDenied());
	}
}
