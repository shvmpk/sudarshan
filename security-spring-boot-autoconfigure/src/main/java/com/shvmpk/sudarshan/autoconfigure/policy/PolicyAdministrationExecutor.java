package com.shvmpk.sudarshan.autoconfigure.policy;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationOperation;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionResolver;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.policy.PolicyLifecycleException;
import com.shvmpk.sudarshan.policy.PolicyManager;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.shvmpk.sudarshan.policy.PolicySimulationService;
import com.shvmpk.sudarshan.policy.PolicyValidationException;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;

/**
 * Authorizes, executes, and audits policy administration operations.
 *
 * <p>
 * Mirrors the fail-closed administrative contract: explicit permission requirement via
 * {@link PolicyAdministrationPermissionResolver}, evaluation via
 * {@link AuthorizationCoordinator}, tenant boundary check when a tenant context is
 * active, and mandatory audit delivery for state-changing policy writes.
 * </p>
 */
public final class PolicyAdministrationExecutor {

	private static final Log logger = LogFactory.getLog(PolicyAdministrationExecutor.class);

	private final PolicyManager policyManager;

	private final PolicySimulationService simulationService;

	private final AuthorizationCoordinator authorizationCoordinator;

	private final PolicyAdministrationPermissionResolver permissionResolver;

	private final AuditPublisher auditPublisher;

	private final Supplier<Optional<TenantContext>> tenantContextSupplier;

	public PolicyAdministrationExecutor(PolicyManager policyManager, PolicySimulationService simulationService,
			AuthorizationCoordinator authorizationCoordinator,
			PolicyAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher) {
		this(policyManager, simulationService, authorizationCoordinator, permissionResolver, auditPublisher,
				Optional::empty);
	}

	public PolicyAdministrationExecutor(PolicyManager policyManager, PolicySimulationService simulationService,
			AuthorizationCoordinator authorizationCoordinator,
			PolicyAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher,
			Supplier<Optional<TenantContext>> tenantContextSupplier) {
		this.policyManager = Objects.requireNonNull(policyManager, "policyManager must not be null");
		this.simulationService = Objects.requireNonNull(simulationService, "simulationService must not be null");
		this.authorizationCoordinator = authorizationCoordinator;
		this.permissionResolver = permissionResolver;
		this.auditPublisher = auditPublisher;
		this.tenantContextSupplier = Objects.requireNonNull(tenantContextSupplier,
				"tenantContextSupplier must not be null");
	}

	public PolicyManager policyManager() {
		return this.policyManager;
	}

	public PolicySimulationService simulationService() {
		return this.simulationService;
	}

	public <T> T execute(PolicyAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, String target, Optional<String> targetTenantId, Supplier<T> action) {
		Objects.requireNonNull(operation, "operation must not be null");
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(targetTenantId, "targetTenantId must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthenticationContext principal = requirePrincipal(authentication);
		Optional<TenantContext> activeTenant = resolveActiveTenant();
		if (activeTenant.isPresent() && targetTenantId.isPresent()
				&& !activeTenant.get().tenantId().equals(targetTenantId.get())) {
			publishSafe(operation, principal, request, target, activeTenant, AuditOutcome.DENIED, false);
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		if (!isAuthorized(operation, principal, activeTenant, request)) {
			publishSafe(operation, principal, request, target, activeTenant, AuditOutcome.DENIED, false);
			throw new SudarshanException(SecurityErrorCode.FORBIDDEN);
		}
		if (operation.isMutating() && this.auditPublisher == null) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
		}
		// Pre-commit audit intent blocks mutating administrative writes before state
		// changes
		// when the required audit pipeline is unavailable.
		if (operation.isMutating()) {
			publishSafe(operation, operation.auditAction() + "_REQUESTED", principal, request, target, activeTenant,
					AuditOutcome.SUCCESS, true);
		}
		T result;
		try {
			result = action.get();
		}
		catch (PolicyValidationException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant,
					AuditOutcome.FAILURE, operation.isMutating());
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED, failure);
		}
		catch (PolicyLifecycleException failure) {
			SecurityErrorCode code = mapLifecycleError(failure.reasonCode());
			AuditOutcome outcome = (code == SecurityErrorCode.FORBIDDEN
					|| code == SecurityErrorCode.TENANT_ACCESS_DENIED) ? AuditOutcome.DENIED
							: (code == SecurityErrorCode.INTEGRATION_UNAVAILABLE ? AuditOutcome.ERROR
									: AuditOutcome.FAILURE);
			publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant, outcome, false);
			throw new SudarshanException(code, failure);
		}
		catch (SudarshanException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant,
					AuditOutcome.FAILURE, false);
			throw failure;
		}
		catch (IllegalArgumentException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant,
					AuditOutcome.FAILURE, false);
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED, failure);
		}
		catch (RuntimeException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant,
					AuditOutcome.ERROR, false);
			throw new SudarshanException(SecurityErrorCode.INTERNAL_ERROR, failure);
		}
		publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant, AuditOutcome.SUCCESS,
				operation.isMutating());
		return result;
	}

	private static AuthenticationContext requirePrincipal(Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()
				|| authentication instanceof AnonymousAuthenticationToken
				|| !(authentication instanceof SudarshanJwtAuthenticationToken token)) {
			throw new SudarshanException(SecurityErrorCode.AUTHENTICATION_REQUIRED);
		}
		return token.authenticationContext();
	}

	private boolean isAuthorized(PolicyAdministrationOperation operation, AuthenticationContext principal,
			Optional<TenantContext> activeTenant, HttpServletRequest request) {
		if (this.authorizationCoordinator == null || this.permissionResolver == null) {
			return false;
		}
		try {
			PolicyAdministrationPermissionRequirement requirement = this.permissionResolver.resolve(operation);
			if (requirement == null || requirement.requiredPermissions().isEmpty()) {
				return false;
			}
			AuthorizationRequest.Builder builder = AuthorizationRequest
				.builder(principal, requirement.resource(), requirement.action())
				.requiredPermissions(requirement.requiredPermissions())
				.correlationId(CorrelationIdContext.resolve(request));
			activeTenant.ifPresent(builder::tenant);
			AuthorizationDecision decision = this.authorizationCoordinator.authorize(builder.build());
			return decision != null && decision.isAllowed();
		}
		catch (RuntimeException failure) {
			return false;
		}
	}

	private Optional<TenantContext> resolveActiveTenant() {
		Optional<TenantContext> context = this.tenantContextSupplier.get();
		return (context == null) ? Optional.empty() : context;
	}

	private void publishSafe(PolicyAdministrationOperation operation, AuthenticationContext principal,
			HttpServletRequest request, String target, Optional<TenantContext> activeTenant, AuditOutcome outcome,
			boolean required) {
		publishSafe(operation, operation.auditAction(), principal, request, target, activeTenant, outcome, required);
	}

	private void publishSafe(PolicyAdministrationOperation operation, String actionLabel,
			AuthenticationContext principal, HttpServletRequest request, String target,
			Optional<TenantContext> activeTenant, AuditOutcome outcome, boolean required) {
		if (this.auditPublisher == null) {
			if (required) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
			}
			return;
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(operation.auditCategory(), actionLabel, outcome)
				.actorId(principal.subject())
				.correlationId(CorrelationIdContext.resolve(request))
				.metadata("operation", operation.name());
			if (target != null && !target.isBlank() && target.length() <= 1024) {
				builder.target(target);
			}
			activeTenant.map(TenantContext::tenantId).ifPresent(builder::tenantId);
			String sourceIp = request.getRemoteAddr();
			if (sourceIp != null && !sourceIp.isBlank() && sourceIp.length() <= 64) {
				builder.sourceIp(sourceIp);
			}
			this.auditPublisher.publishRequired(builder.build());
		}
		catch (SudarshanException failure) {
			if (required) {
				throw (failure.errorCode() == SecurityErrorCode.AUDIT_FAILURE) ? failure
						: new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
			}
			logger.warn("Sudarshan audit unavailable for policy operation=" + operation.name() + " correlationId="
					+ CorrelationIdContext.resolve(request).value());
		}
		catch (RuntimeException failure) {
			if (required) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
			}
			logger.warn("Sudarshan audit unavailable for policy operation=" + operation.name() + " correlationId="
					+ CorrelationIdContext.resolve(request).value());
		}
	}

	private static SecurityErrorCode mapLifecycleError(String reasonCode) {
		if (PolicyReasonCodes.POLICY_NOT_FOUND.equals(reasonCode)) {
			return SecurityErrorCode.NOT_FOUND;
		}
		if (PolicyReasonCodes.POLICY_ALREADY_EXISTS.equals(reasonCode)) {
			return SecurityErrorCode.CONFLICT;
		}
		if (PolicyReasonCodes.POLICY_DENIED.equals(reasonCode)) {
			return SecurityErrorCode.TENANT_ACCESS_DENIED;
		}
		if (PolicyReasonCodes.POLICY_INVALID.equals(reasonCode)) {
			return SecurityErrorCode.VALIDATION_FAILED;
		}
		return SecurityErrorCode.INTEGRATION_UNAVAILABLE;
	}

}
