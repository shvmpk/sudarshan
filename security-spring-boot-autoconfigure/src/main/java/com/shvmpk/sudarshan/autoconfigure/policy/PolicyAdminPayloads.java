package com.shvmpk.sudarshan.autoconfigure.policy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.policy.PolicyTestCase;
import com.shvmpk.sudarshan.policy.PolicyTestCaseResult;
import com.shvmpk.sudarshan.policy.PolicyTestReport;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Validated request and sanitized response DTOs for policy administration APIs.
 */
public final class PolicyAdminPayloads {

	private PolicyAdminPayloads() {
	}

	public record PolicyDefinitionPayload(@NotBlank @Size(max = 255) String policyId,
			@NotBlank @Size(max = 255) String name, @Size(max = 255) String tenantId,
			@Size(max = 255) String applicationId, int priority, @NotNull PolicyEffect effect,
			@NotNull @NotEmpty Map<String, Object> specification) {

		public PolicyDefinition toDefinition() {
			return toDefinitionWithId(this.policyId);
		}

		public PolicyDefinition toDefinitionWithId(String overrideId) {
			PolicyScope scope = new PolicyScope(Optional.ofNullable(this.tenantId).filter(s -> !s.isBlank()),
					Optional.ofNullable(this.applicationId).filter(s -> !s.isBlank()));
			return new PolicyDefinition(overrideId, this.name, scope, this.priority, this.effect, this.specification);
		}
	}

	public record SimulationPrincipalPayload(@NotBlank @Size(max = 512) String subject, @Size(max = 512) String issuer,
			@Size(max = 255) String clientId, Set<String> roles, Set<String> groups, Map<String, Object> attributes) {

		public AuthenticationContext toContext() {
			AuthenticationContext.Builder builder = AuthenticationContext.builder(this.subject);
			if (this.issuer != null && !this.issuer.isBlank()) {
				builder.issuer(this.issuer);
			}
			if (this.clientId != null && !this.clientId.isBlank()) {
				builder.clientId(this.clientId);
			}
			if (this.roles != null) {
				builder.roles(this.roles);
			}
			if (this.groups != null) {
				builder.groups(this.groups);
			}
			if (this.attributes != null) {
				builder.attributes(this.attributes);
			}
			return builder.build();
		}
	}

	public record SimulationRequestPayload(@NotNull @Valid SimulationPrincipalPayload principal,
			@NotBlank @Size(max = 255) String resourceType, @Size(max = 255) String resourceId,
			@NotBlank @Size(max = 255) String action, Set<String> requiredPermissions, @Size(max = 255) String tenantId,
			@Size(max = 255) String applicationId, Map<String, Object> attributes) {

		public AuthorizationRequest toAuthorizationRequest() {
			Resource resource = (this.resourceId != null && !this.resourceId.isBlank())
					? Resource.of(this.resourceType, this.resourceId) : Resource.of(this.resourceType);
			AuthorizationRequest.Builder builder = AuthorizationRequest.builder(this.principal.toContext(), resource,
					Action.of(this.action));
			if (this.requiredPermissions != null && !this.requiredPermissions.isEmpty()) {
				builder.requiredPermissions(this.requiredPermissions.stream().map(Permission::of).toList());
			}
			if (this.tenantId != null && !this.tenantId.isBlank()) {
				builder.tenant(TenantContext.of(this.tenantId));
			}
			if (this.applicationId != null && !this.applicationId.isBlank()) {
				builder.applicationId(this.applicationId);
			}
			if (this.attributes != null) {
				builder.attributes(this.attributes);
			}
			return builder.build();
		}
	}

	public record PolicySimulatePayload(@Valid PolicyDefinitionPayload candidate,
			@NotNull @Valid SimulationRequestPayload request) {
	}

	public record PolicyTestCasePayload(@NotBlank @Size(max = 255) String name,
			@NotNull @Valid SimulationRequestPayload request, @NotNull DecisionOutcome expectedOutcome,
			@Size(max = 128) String expectedReasonCode) {

		public PolicyTestCase toModel() {
			return new PolicyTestCase(this.name, this.request.toAuthorizationRequest(), this.expectedOutcome,
					Optional.ofNullable(this.expectedReasonCode).filter(s -> !s.isBlank()));
		}
	}

	public record PolicyTestSuitePayload(@NotNull @Valid PolicyDefinitionPayload candidate,
			@NotNull @NotEmpty List<@Valid PolicyTestCasePayload> testCases) {
	}

	public record PolicyVersionResponse(String policyId, long version, String name, String tenantId,
			String applicationId, int priority, PolicyEffect effect, Map<String, Object> specification, boolean active,
			Instant createdAt) {

		public static PolicyVersionResponse from(PolicyVersion version) {
			PolicyDefinition def = version.definition();
			return new PolicyVersionResponse(def.policyId(), version.version(), def.name(),
					def.scope().tenantId().orElse(null), def.scope().applicationId().orElse(null), def.priority(),
					def.effect(), def.specification(), version.active(), version.createdAt());
		}
	}

	public record DecisionResponse(DecisionOutcome outcome, List<String> reasonCodes) {

		public static DecisionResponse from(AuthorizationDecision decision) {
			return new DecisionResponse(decision.outcome(), decision.reasonCodes().stream().sorted().toList());
		}
	}

	public record PolicyTestCaseResultResponse(String name, boolean passed, DecisionOutcome expectedOutcome,
			DecisionResponse actualDecision) {

		public static PolicyTestCaseResultResponse from(PolicyTestCaseResult result) {
			return new PolicyTestCaseResultResponse(result.name(), result.passed(), result.expectedOutcome(),
					DecisionResponse.from(result.actualDecision()));
		}
	}

	public record PolicyTestReportResponse(boolean passed, int totalCount, int passedCount,
			List<PolicyTestCaseResultResponse> results) {

		public static PolicyTestReportResponse from(PolicyTestReport report) {
			return new PolicyTestReportResponse(report.passed(), report.totalCount(), report.passedCount(),
					report.results().stream().map(PolicyTestCaseResultResponse::from).toList());
		}
	}

}
