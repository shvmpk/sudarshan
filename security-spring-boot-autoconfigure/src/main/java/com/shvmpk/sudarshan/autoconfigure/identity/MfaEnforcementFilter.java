package com.shvmpk.sudarshan.autoconfigure.identity;

import java.io.IOException;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.keycloak.mfa.MfaClaimEvidence;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator.MfaEvaluationResult;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Post-authentication filter enforcing Keycloak-issued MFA and step-up rules. Emits RFC
 * 9470 {@code WWW-Authenticate} step-up challenges and standardized 401 JSON responses
 * when required MFA evidence is missing or stale.
 */
public final class MfaEnforcementFilter extends OncePerRequestFilter {

	private static final Log logger = LogFactory.getLog(MfaEnforcementFilter.class);

	private final MfaPolicyEvaluator evaluator;

	private final ErrorResponseWriter errorResponseWriter;

	private final TenantContextAccessor tenantContextAccessor;

	private final AuditPublisher auditPublisher;

	private final Optional<String> applicationId;

	public MfaEnforcementFilter(MfaPolicyEvaluator evaluator, ErrorResponseWriter errorResponseWriter,
			TenantContextAccessor tenantContextAccessor, AuditPublisher auditPublisher,
			Optional<String> applicationId) {
		this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
		this.errorResponseWriter = Objects.requireNonNull(errorResponseWriter, "errorResponseWriter must not be null");
		this.tenantContextAccessor = tenantContextAccessor;
		this.auditPublisher = auditPublisher;
		this.applicationId = (applicationId != null) ? applicationId : Optional.empty();
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (!(authentication instanceof SudarshanJwtAuthenticationToken token) || !authentication.isAuthenticated()) {
			filterChain.doFilter(request, response);
			return;
		}
		AuthenticationContext principal = token.authenticationContext();
		Optional<String> tenantId = (this.tenantContextAccessor != null)
				? this.tenantContextAccessor.current().map(TenantContext::tenantId) : Optional.empty();
		MfaClaimEvidence evidence = MfaClaimEvidence.fromClaims(token.getToken().getClaims());
		MfaEvaluationResult result = this.evaluator.evaluate(principal, evidence, tenantId, this.applicationId,
				Optional.ofNullable(request.getRequestURI()));
		if (!result.satisfied()) {
			audit(principal, tenantId, request, "MFA_STEP_UP_REQUIRED", AuditOutcome.DENIED);
			response.setHeader(HttpHeaders.WWW_AUTHENTICATE, result.toWwwAuthenticateChallenge());
			this.errorResponseWriter.write(request, response, SecurityErrorCode.MFA_REQUIRED);
			return;
		}
		if (result.required()) {
			audit(principal, tenantId, request, "MFA_VERIFIED", AuditOutcome.SUCCESS);
		}
		filterChain.doFilter(request, response);
	}

	private void audit(AuthenticationContext principal, Optional<String> tenantId, HttpServletRequest request,
			String action, AuditOutcome outcome) {
		if (this.auditPublisher == null) {
			return;
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(AuditCategory.MFA, action, outcome)
				.actorId(principal.subject())
				.target(request.getRequestURI())
				.correlationId(CorrelationIdContext.resolve(request));
			tenantId.ifPresent(builder::tenantId);
			this.applicationId.ifPresent(builder::applicationId);
			this.auditPublisher.publish(builder.build());
		}
		catch (RuntimeException failure) {
			logger.warn("MFA audit fallback triggered action=" + action);
		}
	}

}
