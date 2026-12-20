package com.shvmpk.sudarshan.core.authorization;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultAuthorizationCoordinatorTest {

	@Test
	void deniesByDefaultWithNoContributorsOrOnlyAbstentions() {
		AuthorizationRequest request = request(Permission.of("REPORT_READ"));
		DefaultAuthorizationCoordinator withoutContributors = new DefaultAuthorizationCoordinator(List.of());

		AuthorizationDecision noContributorDecision = withoutContributors.authorize(request);

		assertTrue(withoutContributors.contributors().isEmpty());
		assertTrue(noContributorDecision.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noContributorDecision.reasonCodes());

		DefaultAuthorizationCoordinator abstaining = new DefaultAuthorizationCoordinator(List.of(
				candidate -> AuthorizationDecision.abstain("PERMISSION_NOT_APPLICABLE"),
				candidate -> AuthorizationDecision.abstain(AuthorizationDecision.NOT_APPLICABLE)));
		AuthorizationDecision abstainedDecision = abstaining.authorize(request);

		assertTrue(abstainedDecision.isDenied());
		assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), abstainedDecision.reasonCodes());
	}

	@Test
	void allowsOnlyWhenAnExplicitAllowExistsAndNoContributorDenies() {
		AuthorizationRequest request = request(Permission.of("REPORT_READ"));
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(
				candidate -> AuthorizationDecision.abstain("GROUP_NOT_APPLICABLE"),
				candidate -> AuthorizationDecision.allow("PERMISSION_MATCHED"),
				candidate -> AuthorizationDecision.abstain("POLICY_NOT_APPLICABLE")));

		AuthorizationDecision decision = coordinator.authorize(request);

		assertTrue(decision.isAllowed());
		assertEquals(List.of("PERMISSION_MATCHED"), decision.reasonCodes());
	}

	@Test
	void andsExplicitRequirementsAndInvokesEveryContributorEvenAfterDeny() {
		Permission read = Permission.of("REPORT_READ");
		Permission export = Permission.of("REPORT_EXPORT");
		AtomicInteger exportEvaluations = new AtomicInteger();
		AuthorizationContributor readContributor = candidate -> candidate.requiredPermissions().contains(read)
				? AuthorizationDecision.allow("REPORT_READ_MATCHED")
				: AuthorizationDecision.abstain("REPORT_READ_NOT_APPLICABLE");
		AuthorizationContributor exportContributor = candidate -> {
			exportEvaluations.incrementAndGet();
			if (!candidate.requiredPermissions().contains(export)) {
				return AuthorizationDecision.abstain("REPORT_EXPORT_NOT_APPLICABLE");
			}
			return Boolean.TRUE.equals(candidate.attributes().get("exportAllowed"))
					? AuthorizationDecision.allow("REPORT_EXPORT_MATCHED")
					: AuthorizationDecision.deny("REPORT_EXPORT_DENIED");
		};
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(
				List.of(readContributor, exportContributor));

		AuthorizationDecision allowed = coordinator.authorize(request(Map.of("exportAllowed", true), read, export));
		assertTrue(allowed.isAllowed());
		assertEquals(List.of("REPORT_READ_MATCHED", "REPORT_EXPORT_MATCHED"), allowed.reasonCodes());

		AuthorizationDecision denied = coordinator.authorize(request(Map.of(), read, export));
		assertTrue(denied.isDenied());
		assertEquals(List.of("REPORT_EXPORT_DENIED"), denied.reasonCodes());
		assertEquals(2, exportEvaluations.get(),
				"all explicit requirements must be evaluated instead of short-circuiting after a decision");
	}

	@Test
	void denyOverridesAllowsAndCombinesDenyReasonsDeterministically() {
		AuthorizationRequest request = request();
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(List.of(
				candidate -> AuthorizationDecision.allow("PERMISSION_MATCHED"),
				candidate -> AuthorizationDecision.abstain("NOT_APPLICABLE"),
				candidate -> AuthorizationDecision.deny("ROLE_MISSING"),
				candidate -> AuthorizationDecision.deny("RESOURCE_NOT_OWNED")));

		AuthorizationDecision decision = coordinator.authorize(request);

		assertTrue(decision.isDenied());
		assertFalse(decision.isAllowed());
		assertEquals(List.of("ROLE_MISSING", "RESOURCE_NOT_OWNED"), decision.reasonCodes());
	}

	@Test
	void deniesFailClosedWhenContributorThrowsReturnsNullOrRequiredAttributeIsUnavailable() {
		AuthorizationRequest request = request(Permission.of("REPORT_READ"));
		AuthorizationContributor allow = candidate -> AuthorizationDecision.allow("PERMISSION_MATCHED");

		AuthorizationContributor failingProvider = candidate -> {
			throw new IllegalStateException("provider-secret-token");
		};
		AuthorizationDecision failed = new DefaultAuthorizationCoordinator(List.of(allow, failingProvider))
			.authorize(request);
		assertTrue(failed.isDenied());
		assertEquals(List.of(AuthorizationDecision.CONTRIBUTOR_FAILED), failed.reasonCodes());
		assertFalse(failed.toString().contains("provider-secret-token"));
		assertFalse(failed.reasonCodes().toString().contains("provider-secret-token"));

		AuthorizationContributor nullDecision = candidate -> null;
		AuthorizationDecision nullResult = new DefaultAuthorizationCoordinator(
				List.of(allow, failingProvider, nullDecision))
			.authorize(request);
		assertTrue(nullResult.isDenied());
		assertEquals(List.of(AuthorizationDecision.CONTRIBUTOR_FAILED,
				AuthorizationDecision.CONTRIBUTOR_NULL_DECISION), nullResult.reasonCodes());

		AttributeProvider emptyProvider = candidate -> Map.of();
		AuthorizationContributor missingAttributeContributor = candidate -> {
			Map<String, Object> attributes = emptyProvider.provideAttributes(candidate);
			return attributes.containsKey("department")
					? AuthorizationDecision.allow("ATTRIBUTE_MATCHED")
					: AuthorizationDecision.deny("REQUIRED_ATTRIBUTE_MISSING");
		};
		AuthorizationDecision missingAttribute = new DefaultAuthorizationCoordinator(
				List.of(allow, missingAttributeContributor))
			.authorize(request);
		assertTrue(missingAttribute.isDenied());
		assertEquals(List.of("REQUIRED_ATTRIBUTE_MISSING"), missingAttribute.reasonCodes());

		AttributeProvider unavailableProvider = candidate -> {
			throw new IllegalStateException("attribute-provider-secret");
		};
		AuthorizationContributor unavailableAttributeRequirement = candidate -> {
			Map<String, Object> attributes = unavailableProvider.provideAttributes(candidate);
			return attributes.containsKey("department")
					? AuthorizationDecision.allow("ATTRIBUTE_MATCHED")
					: AuthorizationDecision.abstain("REQUIRED_ATTRIBUTE_MISSING");
		};
		AuthorizationDecision unavailableProviderResult = new DefaultAuthorizationCoordinator(
				List.of(allow, unavailableAttributeRequirement))
			.authorize(request);
		assertTrue(unavailableProviderResult.isDenied());
		assertEquals(List.of(AuthorizationDecision.CONTRIBUTOR_FAILED), unavailableProviderResult.reasonCodes());
		assertFalse(unavailableProviderResult.toString().contains("attribute-provider-secret"));
	}

	@Test
	void copiesContributorsRejectsNullInputsAndUsesSafeReasonCodes() {
		AuthorizationContributor allow = candidate -> AuthorizationDecision.allow("PERMISSION_MATCHED");
		List<AuthorizationContributor> mutable = new ArrayList<>();
		mutable.add(allow);
		DefaultAuthorizationCoordinator coordinator = new DefaultAuthorizationCoordinator(mutable);

		mutable.clear();

		assertEquals(List.of(allow), coordinator.contributors());
		assertThrows(UnsupportedOperationException.class, () -> coordinator.contributors().add(allow));
		assertThrows(NullPointerException.class,
				() -> new DefaultAuthorizationCoordinator((List<AuthorizationContributor>) null));
		List<AuthorizationContributor> withNull = new ArrayList<>();
		withNull.add(null);
		assertThrows(NullPointerException.class, () -> new DefaultAuthorizationCoordinator(withNull));
		assertThrows(NullPointerException.class, () -> coordinator.authorize(null));

		AuthorizationCoordinator custom = candidate -> AuthorizationDecision.deny("CUSTOM_DENIAL");
		assertEquals(List.of("CUSTOM_DENIAL"), custom.authorize(request()).reasonCodes());
	}

	private static AuthorizationRequest request(Permission... permissions) {
		return request(Map.of(), permissions);
	}

	private static AuthorizationRequest request(Map<String, Object> attributes, Permission... permissions) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(
				AuthenticationContext.builder("user-42")
					.role("REPORT_VIEWER")
					.attribute("department", "finance")
					.build(),
				Resource.of("report", "annual-2026"), Action.of("READ"))
			.attributes(attributes);
		for (Permission permission : permissions) {
			builder.requiredPermission(permission);
		}
		return builder.build();
	}

}
