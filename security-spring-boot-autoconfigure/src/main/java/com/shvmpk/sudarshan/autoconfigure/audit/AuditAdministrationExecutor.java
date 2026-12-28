package com.shvmpk.sudarshan.autoconfigure.audit;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.audit.AuditExportService;
import com.shvmpk.sudarshan.audit.AuditRetentionService;
import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.audit.AuditStore.AuditQuery;
import com.shvmpk.sudarshan.audit.AuditStore.AuditVerificationResult;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationOperation;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.PlatformAdministrationAuthorizer;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;

/**
 * Authorizes, tenant-scopes, executes, and audits audit administration operations
 * (search, integrity verification, export, retention purge).
 */
public final class AuditAdministrationExecutor {

	private static final Log logger = LogFactory.getLog(AuditAdministrationExecutor.class);

	private final AuditStore auditStore;

	private final AuditExportService exportService;

	private final AuditRetentionService retentionService;

	private final AuthorizationCoordinator authorizationCoordinator;

	private final AuditAdministrationPermissionResolver permissionResolver;

	private final AuditPublisher auditPublisher;

	private final TenantContextAccessor tenantContextAccessor;

	private final PlatformAdministrationAuthorizer platformAuthorizer;

	public AuditAdministrationExecutor(AuditStore auditStore, AuditExportService exportService,
			AuditRetentionService retentionService, AuthorizationCoordinator authorizationCoordinator,
			AuditAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher,
			TenantContextAccessor tenantContextAccessor) {
		this(auditStore, exportService, retentionService, authorizationCoordinator, permissionResolver, auditPublisher,
				tenantContextAccessor, PlatformAdministrationAuthorizer.DENY_ALL);
	}

	public AuditAdministrationExecutor(AuditStore auditStore, AuditExportService exportService,
			AuditRetentionService retentionService, AuthorizationCoordinator authorizationCoordinator,
			AuditAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher,
			TenantContextAccessor tenantContextAccessor, PlatformAdministrationAuthorizer platformAuthorizer) {
		this.auditStore = Objects.requireNonNull(auditStore, "auditStore must not be null");
		this.exportService = Objects.requireNonNull(exportService, "exportService must not be null");
		this.retentionService = retentionService;
		this.authorizationCoordinator = authorizationCoordinator;
		this.permissionResolver = permissionResolver;
		this.auditPublisher = auditPublisher;
		this.tenantContextAccessor = tenantContextAccessor;
		this.platformAuthorizer = (platformAuthorizer != null) ? platformAuthorizer
				: PlatformAdministrationAuthorizer.DENY_ALL;
	}

	public AuditStore auditStore() {
		return this.auditStore;
	}

	public AuditExportService exportService() {
		return this.exportService;
	}

	public AuditRetentionService retentionService() {
		return this.retentionService;
	}

	public Optional<TenantContext> activeTenant() {
		return (this.tenantContextAccessor != null) ? this.tenantContextAccessor.current() : Optional.empty();
	}

	public <T> T execute(AuditAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, Optional<String> requestedTenant, boolean platformWide, Supplier<T> action) {
		Objects.requireNonNull(operation, "operation must not be null");
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(requestedTenant, "requestedTenant must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthenticationContext principal = requirePrincipal(authentication);
		Optional<TenantContext> activeTenant = activeTenant();
		if (activeTenant.isPresent() && !this.platformAuthorizer.isPlatformAdmin(principal)) {
			if (platformWide
					|| (requestedTenant.isPresent() && !activeTenant.get().tenantId().equals(requestedTenant.get()))) {
				publishSafe(operation, principal, request, activeTenant, AuditOutcome.DENIED, false);
				throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
			}
		}
		if (!isAuthorized(operation, principal, activeTenant, request)) {
			publishSafe(operation, principal, request, activeTenant, AuditOutcome.DENIED, false);
			throw new SudarshanException(SecurityErrorCode.FORBIDDEN);
		}
		if (operation.isMutating()) {
			if (this.auditPublisher == null) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
			}
			publishSafe(operation, principal, request, activeTenant, AuditOutcome.SUCCESS, true);
		}
		T result = action.get();
		publishSafe(operation, principal, request, activeTenant, AuditOutcome.SUCCESS, false);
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

	private boolean isAuthorized(AuditAdministrationOperation operation, AuthenticationContext principal,
			Optional<TenantContext> activeTenant, HttpServletRequest request) {
		if (this.authorizationCoordinator == null || this.permissionResolver == null) {
			return false;
		}
		try {
			AuditAdministrationPermissionRequirement requirement = this.permissionResolver.resolve(operation);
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

	private void publishSafe(AuditAdministrationOperation operation, AuthenticationContext principal,
			HttpServletRequest request, Optional<TenantContext> activeTenant, AuditOutcome outcome, boolean required) {
		if (this.auditPublisher == null) {
			if (required) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
			}
			return;
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(operation.auditCategory(), operation.auditAction(), outcome)
				.actorId(principal.subject())
				.correlationId(CorrelationIdContext.resolve(request));
			activeTenant.map(TenantContext::tenantId).ifPresent(builder::tenantId);
			if (required) {
				this.auditPublisher.publishRequired(builder.build());
			}
			else {
				this.auditPublisher.publish(builder.build());
			}
		}
		catch (SudarshanException failure) {
			if (required) {
				throw failure;
			}
			logger.warn("Audit self-log fallback triggered for operation=" + operation.name());
		}
		catch (RuntimeException failure) {
			if (required) {
				throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
			}
			logger.warn("Audit self-log fallback triggered for operation=" + operation.name());
		}
	}

	public record AuditEventResponse(String eventId, Instant timestamp, String category, String action, String outcome,
			String actorId, String target, String tenantId, String applicationId, String sourceIp, String correlationId,
			Map<String, Object> metadata) {

		public static AuditEventResponse from(AuditEvent event) {
			return new AuditEventResponse(event.eventId(), event.timestamp(), event.category().name(), event.action(),
					event.outcome().name(), event.actorId().orElse(null), event.target().orElse(null),
					event.tenantId().orElse(null), event.applicationId().orElse(null), event.sourceIp().orElse(null),
					event.correlationId().map(CorrelationId::value).orElse(null), event.metadata());
		}
	}

	public record AuditPurgeResponse(long purgedCount) {
	}

	public AuditQuery effectiveQuery(Optional<String> requestedTenant,
			Optional<com.shvmpk.sudarshan.core.audit.AuditCategory> category, Optional<AuditOutcome> outcome,
			Optional<String> actorId, Optional<String> correlationId, Optional<Instant> from, Optional<Instant> to,
			int offset, int limit) {
		Optional<String> tenantFilter = activeTenant().map(TenantContext::tenantId).or(() -> requestedTenant);
		return new AuditQuery(tenantFilter, category, outcome, actorId, correlationId, from, to, offset, limit);
	}

	public List<AuditEventResponse> queryEvents(AuditQuery query) {
		return this.auditStore.query(query).stream().map(AuditEventResponse::from).toList();
	}

	public AuditVerificationResult verifyChain() {
		return this.auditStore.verifyChain();
	}

}
