package com.shvmpk.sudarshan.autoconfigure.multitenancy;

import java.time.Instant;
import java.util.Map;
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
import com.shvmpk.sudarshan.core.authorization.PlatformAdministrationAuthorizer;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationOperation;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantRecord;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;

/**
 * Authorizes, executes, enforces cross-tenant denial, and audits tenant lifecycle
 * administration operations.
 */
public final class TenantAdministrationExecutor {

	private static final Log logger = LogFactory.getLog(TenantAdministrationExecutor.class);

	private final TenantLifecycleService lifecycleService;

	private final AuthorizationCoordinator authorizationCoordinator;

	private final TenantAdministrationPermissionResolver permissionResolver;

	private final AuditPublisher auditPublisher;

	private final TenantContextAccessor tenantContextAccessor;

	private final PlatformAdministrationAuthorizer platformAuthorizer;

	public TenantAdministrationExecutor(TenantLifecycleService lifecycleService,
			AuthorizationCoordinator authorizationCoordinator,
			TenantAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher,
			TenantContextAccessor tenantContextAccessor) {
		this(lifecycleService, authorizationCoordinator, permissionResolver, auditPublisher, tenantContextAccessor,
				PlatformAdministrationAuthorizer.DENY_ALL);
	}

	public TenantAdministrationExecutor(TenantLifecycleService lifecycleService,
			AuthorizationCoordinator authorizationCoordinator,
			TenantAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher,
			TenantContextAccessor tenantContextAccessor, PlatformAdministrationAuthorizer platformAuthorizer) {
		this.lifecycleService = Objects.requireNonNull(lifecycleService, "lifecycleService must not be null");
		this.authorizationCoordinator = authorizationCoordinator;
		this.permissionResolver = permissionResolver;
		this.auditPublisher = auditPublisher;
		this.tenantContextAccessor = tenantContextAccessor;
		this.platformAuthorizer = (platformAuthorizer != null) ? platformAuthorizer
				: PlatformAdministrationAuthorizer.DENY_ALL;
	}

	public TenantLifecycleService lifecycleService() {
		return this.lifecycleService;
	}

	public <T> T execute(TenantAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, String targetTenantId, boolean platformWide, Supplier<T> action) {
		Objects.requireNonNull(operation, "operation must not be null");
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthenticationContext principal = requirePrincipal(authentication);
		Optional<TenantContext> activeTenant = (this.tenantContextAccessor != null)
				? this.tenantContextAccessor.current() : Optional.empty();
		// Cross-tenant administrative protection: a tenant-scoped caller cannot
		// manage another tenant or perform platform-wide registration/listing/deletion
		// unless explicitly authorized by an application-supplied
		// PlatformAdministrationAuthorizer.
		if (activeTenant.isPresent() && !this.platformAuthorizer.isPlatformAdmin(principal)) {
			if (platformWide || (targetTenantId != null && !activeTenant.get().tenantId().equals(targetTenantId))) {
				publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
						AuditOutcome.DENIED, false);
				throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
			}
		}
		if (!isAuthorized(operation, principal, activeTenant, request)) {
			publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
					AuditOutcome.DENIED, false);
			throw new SudarshanException(SecurityErrorCode.FORBIDDEN);
		}
		if (operation.isMutating()) {
			if (this.auditPublisher == null) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
			}
			publishSafe(operation, operation.auditAction() + "_REQUESTED", principal, request, targetTenantId,
					activeTenant, AuditOutcome.SUCCESS, true);
		}
		T result;
		try {
			result = action.get();
		}
		catch (SudarshanException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
					AuditOutcome.FAILURE, false);
			throw failure;
		}
		catch (IllegalArgumentException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
					AuditOutcome.FAILURE, false);
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED, failure);
		}
		catch (RuntimeException failure) {
			publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
					AuditOutcome.ERROR, false);
			throw new SudarshanException(SecurityErrorCode.INTERNAL_ERROR, failure);
		}
		publishSafe(operation, operation.auditAction(), principal, request, targetTenantId, activeTenant,
				AuditOutcome.SUCCESS, operation.isMutating());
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

	private boolean isAuthorized(TenantAdministrationOperation operation, AuthenticationContext principal,
			Optional<TenantContext> activeTenant, HttpServletRequest request) {
		if (this.authorizationCoordinator == null || this.permissionResolver == null) {
			return false;
		}
		try {
			TenantAdministrationPermissionRequirement requirement = this.permissionResolver.resolve(operation);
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

	private void publishSafe(TenantAdministrationOperation operation, String actionLabel,
			AuthenticationContext principal, HttpServletRequest request, String targetTenantId,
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
			if (targetTenantId != null && !targetTenantId.isBlank()) {
				builder.target(targetTenantId);
			}
			activeTenant.map(TenantContext::tenantId).ifPresent(builder::tenantId);
			this.auditPublisher.publishRequired(builder.build());
		}
		catch (SudarshanException failure) {
			if (required) {
				throw (failure.errorCode() == SecurityErrorCode.AUDIT_FAILURE) ? failure
						: new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
			}
			logger.warn("Sudarshan audit unavailable for tenant operation=" + operation.name());
		}
		catch (RuntimeException failure) {
			if (required) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
			}
			logger.warn("Sudarshan audit unavailable for tenant operation=" + operation.name());
		}
	}

	public record TenantRegisterPayload(@NotBlank @Size(max = 255) String tenantId,
			@NotBlank @Size(max = 255) String displayName, @Size(max = 255) String realmName,
			@Size(max = 255) String clientId, @Size(max = 255) String idpAlias, Map<String, Object> config) {
	}

	public record TenantUpdatePayload(@NotBlank @Size(max = 255) String displayName, @Size(max = 255) String realmName,
			@Size(max = 255) String clientId, @Size(max = 255) String idpAlias, Map<String, Object> config) {
	}

	public record TenantResponse(String tenantId, String displayName, TenantStatus status, String realmName,
			String clientId, String idpAlias, TenantIsolationMode isolationMode, String isolationKey,
			Map<String, Object> config, Instant createdAt, Instant updatedAt) {

		public static TenantResponse from(TenantRecord record) {
			return new TenantResponse(record.tenantId(), record.displayName(), record.status(),
					record.realmName().orElse(null), record.clientId().orElse(null), record.idpAlias().orElse(null),
					record.isolationMode(), record.isolationKey(), record.config(), record.createdAt(),
					record.updatedAt());
		}
	}

}
