package com.shvmpk.sudarshan.autoconfigure.identity;

import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationOperation;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;

/**
 * Authorizes, executes, and audits identity administration operations.
 *
 * <p>Every operation requires an authenticated framework principal, an
 * application-supplied explicit permission requirement, and an allowing
 * decision from the central authorization coordinator. Missing resolvers,
 * coordinators, permissions, invalid requirements, evaluation failures, and
 * denials all fail closed. Successful, denied, and failed operations publish
 * immutable audit events through the core publisher; an absent or failing
 * publisher fails the administrative write closed.</p>
 */
public final class IdentityAdministrationExecutor {

	private static final Log logger = LogFactory.getLog(IdentityAdministrationExecutor.class);

	private final IdentityManagementClient client;

	private final AuthorizationCoordinator authorizationCoordinator;

	private final IdentityAdministrationPermissionResolver permissionResolver;

	private final AuditPublisher auditPublisher;

	/**
	 * Creates an executor with optional authorization and audit collaborators.
	 * Missing collaborators deny or fail closed at execution time.
	 * @param client identity management client
	 * @param authorizationCoordinator central authorization coordinator, or
	 * {@code null} when authorization is disabled
	 * @param permissionResolver application-supplied operation permission
	 * mapping, or {@code null} when none is configured
	 * @param auditPublisher audit publisher, or {@code null} when none is
	 * configured
	 */
	public IdentityAdministrationExecutor(IdentityManagementClient client,
			AuthorizationCoordinator authorizationCoordinator,
			IdentityAdministrationPermissionResolver permissionResolver, AuditPublisher auditPublisher) {
		this.client = Objects.requireNonNull(client, "client must not be null");
		this.authorizationCoordinator = authorizationCoordinator;
		this.permissionResolver = permissionResolver;
		this.auditPublisher = auditPublisher;
	}

	/**
	 * Returns the underlying identity management client for controller
	 * delegation.
	 * @return identity management client
	 */
	public IdentityManagementClient client() {
		return this.client;
	}

	/**
	 * Executes an operation with a fixed safe audit target.
	 * @param operation administrative operation
	 * @param authentication current authentication
	 * @param request current HTTP request
	 * @param target safe audit target identifier, or {@code null}
	 * @param action provider operation
	 * @param <T> result type
	 * @return operation result
	 */
	public <T> T execute(IdentityAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, String target, Supplier<T> action) {
		return executeInternal(operation, authentication, request, ignored -> target, action);
	}

	/**
	 * Executes an operation whose safe audit target is derived from its result.
	 * @param operation administrative operation
	 * @param authentication current authentication
	 * @param request current HTTP request
	 * @param successTargetResolver safe target resolver for successful results
	 * @param action provider operation
	 * @param <T> result type
	 * @return operation result
	 */
	public <T> T executeWithResultTarget(IdentityAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, Function<T, String> successTargetResolver, Supplier<T> action) {
		Objects.requireNonNull(successTargetResolver, "successTargetResolver must not be null");
		return executeInternal(operation, authentication, request, successTargetResolver, action);
	}

	/**
	 * Executes a void operation with a fixed safe audit target.
	 * @param operation administrative operation
	 * @param authentication current authentication
	 * @param request current HTTP request
	 * @param target safe audit target identifier, or {@code null}
	 * @param action provider operation
	 */
	public void executeVoid(IdentityAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, String target, Runnable action) {
		Objects.requireNonNull(action, "action must not be null");
		executeInternal(operation, authentication, request, ignored -> target, () -> {
			action.run();
			return null;
		});
	}

	private <T> T executeInternal(IdentityAdministrationOperation operation, Authentication authentication,
			HttpServletRequest request, Function<T, String> successTargetResolver, Supplier<T> action) {
		Objects.requireNonNull(operation, "operation must not be null");
		Objects.requireNonNull(request, "request must not be null");
		Objects.requireNonNull(successTargetResolver, "successTargetResolver must not be null");
		Objects.requireNonNull(action, "action must not be null");
		AuthenticationContext principal = requirePrincipal(authentication);
		if (!isAuthorized(operation, principal, request)) {
			publishDenied(operation, principal, request);
			throw new SudarshanException(SecurityErrorCode.FORBIDDEN);
		}
		if (this.auditPublisher == null) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
		}

		T result;
		try {
			result = action.get();
		}
		catch (SudarshanException failure) {
			publish(operation, principal, request, null, auditOutcome(failure.errorCode()));
			throw failure;
		}
		catch (IllegalArgumentException failure) {
			publish(operation, principal, request, null, AuditOutcome.FAILURE);
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED, failure);
		}
		catch (RuntimeException failure) {
			publish(operation, principal, request, null, AuditOutcome.ERROR);
			throw new SudarshanException(SecurityErrorCode.INTERNAL_ERROR, failure);
		}

		String target = null;
		try {
			target = successTargetResolver.apply(result);
		}
		catch (RuntimeException ignored) {
			// Auditing remains safe and target-free rather than failing after mutation.
		}
		publish(operation, principal, request, target, AuditOutcome.SUCCESS);
		return result;
	}

	private static AuthenticationContext requirePrincipal(Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()
				|| authentication instanceof AnonymousAuthenticationToken) {
			throw new SudarshanException(SecurityErrorCode.AUTHENTICATION_REQUIRED);
		}
		if (!(authentication instanceof SudarshanJwtAuthenticationToken token)) {
			throw new SudarshanException(SecurityErrorCode.AUTHENTICATION_REQUIRED);
		}
		return token.authenticationContext();
	}

	private boolean isAuthorized(IdentityAdministrationOperation operation, AuthenticationContext principal,
			HttpServletRequest request) {
		if (this.authorizationCoordinator == null || this.permissionResolver == null) {
			return false;
		}
		try {
			IdentityAdministrationPermissionRequirement requirement = this.permissionResolver.resolve(operation);
			if (requirement == null || requirement.requiredPermissions().isEmpty()) {
				return false;
			}
			AuthorizationRequest authorizationRequest = AuthorizationRequest
				.builder(principal, requirement.resource(), requirement.action())
				.requiredPermissions(requirement.requiredPermissions())
				.correlationId(CorrelationIdContext.resolve(request))
				.build();
			AuthorizationDecision decision = this.authorizationCoordinator.authorize(authorizationRequest);
			return decision != null && decision.isAllowed();
		}
		catch (RuntimeException failure) {
			return false;
		}
	}

	private void publishDenied(IdentityAdministrationOperation operation, AuthenticationContext principal,
			HttpServletRequest request) {
		try {
			publish(operation, principal, request, null, AuditOutcome.DENIED);
		}
		catch (SudarshanException failure) {
			// A denial stays a denial even when audit delivery is unavailable, while
			// the fallback marker records that audit could not capture the denial.
			logger.warn("Sudarshan audit unavailable for denied identity administration operation="
					+ operation.name() + " correlationId=" + CorrelationIdContext.resolve(request).value());
		}
	}

	private void publish(IdentityAdministrationOperation operation, AuthenticationContext principal,
			HttpServletRequest request, String target, AuditOutcome outcome) {
		if (this.auditPublisher == null) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(operation.auditCategory(), operation.auditAction(), outcome)
				.actorId(principal.subject())
				.correlationId(CorrelationIdContext.resolve(request))
				.metadata("operation", operation.name());
			String safeTarget = safeTarget(target);
			if (safeTarget != null) {
				builder.target(safeTarget);
			}
			String sourceIp = safeSourceIp(request.getRemoteAddr());
			if (sourceIp != null) {
				builder.sourceIp(sourceIp);
			}
			AuditEvent event = builder.build();
			this.auditPublisher.publishRequired(event);
		}
		catch (SudarshanException failure) {
			if (failure.errorCode() == SecurityErrorCode.AUDIT_FAILURE) {
				throw failure;
			}
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
		}
		catch (RuntimeException failure) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
		}
	}

	private static AuditOutcome auditOutcome(SecurityErrorCode errorCode) {
		return switch (errorCode) {
			case INTERNAL_ERROR, CONFIGURATION_ERROR, INTEGRATION_UNAVAILABLE, AUDIT_FAILURE -> AuditOutcome.ERROR;
			default -> AuditOutcome.FAILURE;
		};
	}

	private static String safeTarget(String target) {
		if (target == null || target.isBlank() || target.length() > 1024 || containsControlCharacter(target)) {
			return null;
		}
		return target;
	}

	private static String safeSourceIp(String sourceIp) {
		if (sourceIp == null) {
			return null;
		}
		String candidate = sourceIp.trim();
		if (candidate.isEmpty() || candidate.length() > 64 || containsControlCharacter(candidate)) {
			return null;
		}
		return candidate;
	}

	private static boolean containsControlCharacter(String value) {
		for (int index = 0; index < value.length(); index++) {
			if (Character.isISOControl(value.charAt(index))) {
				return true;
			}
		}
		return false;
	}

}
