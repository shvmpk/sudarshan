package com.shvmpk.sudarshan.autoconfigure.policy.web;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.DecisionResponse;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.PolicyDefinitionPayload;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.PolicySimulatePayload;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.PolicyTestReportResponse;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.PolicyTestSuitePayload;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdminPayloads.PolicyVersionResponse;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdministrationExecutor;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationOperation;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.policy.PolicyTestCase;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Secured administrative REST API for dynamic policy management, version history, atomic
 * rollback, simulation, and declarative policy testing.
 *
 * <p>
 * Registered only conditionally when policy management is enabled; absent when disabled.
 * </p>
 */
@RestController
@Validated
@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.policy.PolicyModule")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@RequestMapping("/api/admin/policies")
public class PolicyAdminController {

	private final PolicyAdministrationExecutor executor;

	public PolicyAdminController(PolicyAdministrationExecutor executor) {
		this.executor = Objects.requireNonNull(executor, "executor must not be null");
	}

	@PostMapping
	public ResponseEntity<PolicyVersionResponse> create(@Valid @RequestBody PolicyDefinitionPayload payload,
			Authentication authentication, HttpServletRequest request) {
		PolicyDefinition definition = payload.toDefinition();
		PolicyVersion created = this.executor.execute(PolicyAdministrationOperation.POLICY_CREATE, authentication,
				request, definition.policyId(), definition.scope().tenantId(),
				() -> this.executor.policyManager().create(definition));
		return ResponseEntity.status(HttpStatus.CREATED).body(PolicyVersionResponse.from(created));
	}

	@PostMapping("/{policyId}/versions")
	public ResponseEntity<PolicyVersionResponse> update(@PathVariable String policyId,
			@Valid @RequestBody PolicyDefinitionPayload payload, Authentication authentication,
			HttpServletRequest request) {
		if (!policyId.equals(payload.policyId())) {
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED);
		}
		PolicyDefinition definition = payload.toDefinitionWithId(policyId);
		PolicyVersion updated = this.executor.execute(PolicyAdministrationOperation.POLICY_UPDATE, authentication,
				request, policyId, definition.scope().tenantId(),
				() -> this.executor.policyManager().update(definition));
		return ResponseEntity.status(HttpStatus.CREATED).body(PolicyVersionResponse.from(updated));
	}

	@GetMapping("/{policyId}")
	public ResponseEntity<PolicyVersionResponse> getActive(@PathVariable String policyId, Authentication authentication,
			HttpServletRequest request) {
		PolicyVersion active = this.executor.execute(PolicyAdministrationOperation.POLICY_READ, authentication, request,
				policyId, Optional.empty(),
				() -> this.executor.policyManager()
					.findActive(policyId)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND)));
		return ResponseEntity.ok(PolicyVersionResponse.from(active));
	}

	@GetMapping
	public ResponseEntity<List<PolicyVersionResponse>> listByScope(@RequestParam(required = false) String tenantId,
			@RequestParam(required = false) String applicationId, Authentication authentication,
			HttpServletRequest request) {
		PolicyScope scope = new PolicyScope(Optional.ofNullable(tenantId).filter(s -> !s.isBlank()),
				Optional.ofNullable(applicationId).filter(s -> !s.isBlank()));
		List<PolicyVersion> versions = this.executor.execute(PolicyAdministrationOperation.POLICY_LIST, authentication,
				request, null, scope.tenantId(), () -> this.executor.policyManager().listActiveByScope(scope));
		return ResponseEntity.ok(versions.stream().map(PolicyVersionResponse::from).toList());
	}

	@GetMapping("/{policyId}/versions")
	public ResponseEntity<List<PolicyVersionResponse>> history(@PathVariable String policyId,
			Authentication authentication, HttpServletRequest request) {
		List<PolicyVersion> versions = this.executor.execute(PolicyAdministrationOperation.POLICY_HISTORY_READ,
				authentication, request, policyId, Optional.empty(),
				() -> this.executor.policyManager().history(policyId));
		return ResponseEntity.ok(versions.stream().map(PolicyVersionResponse::from).toList());
	}

	@GetMapping("/{policyId}/versions/{version}")
	public ResponseEntity<PolicyVersionResponse> getVersion(@PathVariable String policyId,
			@PathVariable @Min(1) long version, Authentication authentication, HttpServletRequest request) {
		PolicyVersion found = this.executor.execute(PolicyAdministrationOperation.POLICY_VERSION_READ, authentication,
				request, policyId + ":v" + version, Optional.empty(),
				() -> this.executor.policyManager()
					.findVersion(policyId, version)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND)));
		return ResponseEntity.ok(PolicyVersionResponse.from(found));
	}

	@PostMapping("/{policyId}/versions/{version}/activate")
	public ResponseEntity<PolicyVersionResponse> activate(@PathVariable String policyId,
			@PathVariable @Min(1) long version, Authentication authentication, HttpServletRequest request) {
		PolicyVersion activated = this.executor.execute(PolicyAdministrationOperation.POLICY_ACTIVATE, authentication,
				request, policyId + ":v" + version, Optional.empty(),
				() -> this.executor.policyManager().activate(policyId, version));
		return ResponseEntity.ok(PolicyVersionResponse.from(activated));
	}

	@PostMapping("/{policyId}/versions/{version}/rollback")
	public ResponseEntity<PolicyVersionResponse> rollback(@PathVariable String policyId,
			@PathVariable @Min(1) long version, Authentication authentication, HttpServletRequest request) {
		PolicyVersion rolledBack = this.executor.execute(PolicyAdministrationOperation.POLICY_ROLLBACK, authentication,
				request, policyId + ":v" + version, Optional.empty(),
				() -> this.executor.policyManager().rollback(policyId, version));
		return ResponseEntity.ok(PolicyVersionResponse.from(rolledBack));
	}

	@PostMapping("/{policyId}/deactivate")
	public ResponseEntity<Void> deactivate(@PathVariable String policyId, Authentication authentication,
			HttpServletRequest request) {
		boolean deactivated = this.executor.execute(PolicyAdministrationOperation.POLICY_DEACTIVATE, authentication,
				request, policyId, Optional.empty(), () -> this.executor.policyManager().deactivate(policyId));
		if (!deactivated) {
			throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		return ResponseEntity.noContent().build();
	}

	@DeleteMapping("/{policyId}")
	public ResponseEntity<Void> delete(@PathVariable String policyId, Authentication authentication,
			HttpServletRequest request) {
		boolean deleted = this.executor.execute(PolicyAdministrationOperation.POLICY_DELETE, authentication, request,
				policyId, Optional.empty(), () -> this.executor.policyManager().delete(policyId));
		if (!deleted) {
			throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/simulate")
	public ResponseEntity<DecisionResponse> simulate(@Valid @RequestBody PolicySimulatePayload payload,
			Authentication authentication, HttpServletRequest request) {
		Optional<String> tenantScope = (payload.candidate() != null)
				? payload.candidate().toDefinition().scope().tenantId()
				: Optional.ofNullable(payload.request().tenantId()).filter(s -> !s.isBlank());
		String target = (payload.candidate() != null) ? payload.candidate().policyId() : "active-policies";
		return ResponseEntity.ok(DecisionResponse.from(this.executor.execute(
				PolicyAdministrationOperation.POLICY_SIMULATE, authentication, request, target, tenantScope,
				() -> (payload.candidate() != null)
						? this.executor.simulationService()
							.simulate(payload.candidate().toDefinition(), payload.request().toAuthorizationRequest())
						: this.executor.simulationService()
							.simulateActive(payload.request().toAuthorizationRequest()))));
	}

	@PostMapping("/test")
	public ResponseEntity<PolicyTestReportResponse> test(@Valid @RequestBody PolicyTestSuitePayload payload,
			Authentication authentication, HttpServletRequest request) {
		PolicyDefinition candidate = payload.candidate().toDefinition();
		List<PolicyTestCase> cases = payload.testCases().stream().map(c -> c.toModel()).toList();
		return ResponseEntity
			.ok(PolicyTestReportResponse.from(this.executor.execute(PolicyAdministrationOperation.POLICY_TEST,
					authentication, request, candidate.policyId(), candidate.scope().tenantId(),
					() -> this.executor.simulationService().testPolicy(candidate, cases))));
	}

}
