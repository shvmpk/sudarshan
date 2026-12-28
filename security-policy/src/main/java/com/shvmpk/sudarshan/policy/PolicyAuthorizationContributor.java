package com.shvmpk.sudarshan.policy;

import java.util.Objects;

import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Authorization contributor delegating policy evaluation to the configured
 * {@link PolicyEngine}.
 *
 * <p>
 * Engine errors, missing engines, and {@code null} decisions fail closed as explicit
 * denials with safe reason codes so policy failures never abstain into an allow. When an
 * {@link AuditPublisher} is supplied, policy decisions are audited using non-blocking
 * fallback logging on transient audit failures so runtime traffic is not dropped during
 * an audit outage.
 * </p>
 */
public final class PolicyAuthorizationContributor implements AuthorizationContributor {

	private static final Logger log = LoggerFactory.getLogger(PolicyAuthorizationContributor.class);

	private final PolicyEngine engine;

	private final AuditPublisher auditPublisher;

	/**
	 * Creates a fail-closed contributor with no configured engine.
	 */
	public PolicyAuthorizationContributor() {
		this.engine = null;
		this.auditPublisher = null;
	}

	/**
	 * Creates a contributor backed by the supplied engine.
	 * @param engine policy engine
	 */
	public PolicyAuthorizationContributor(PolicyEngine engine) {
		this(engine, null);
	}

	/**
	 * Creates a contributor backed by the supplied engine and optional audit publisher
	 * for decision logging.
	 * @param engine policy engine
	 * @param auditPublisher optional audit publisher
	 */
	public PolicyAuthorizationContributor(PolicyEngine engine, AuditPublisher auditPublisher) {
		this.engine = Objects.requireNonNull(engine, "engine must not be null");
		this.auditPublisher = auditPublisher;
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		AuthorizationDecision decision;
		if (this.engine == null) {
			decision = AuthorizationDecision.deny(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE);
		}
		else {
			try {
				AuthorizationDecision evaluated = this.engine.evaluate(request);
				decision = (evaluated != null) ? evaluated
						: AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
			}
			catch (RuntimeException failure) {
				decision = AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
			}
		}
		auditDecision(request, decision);
		return decision;
	}

	private void auditDecision(AuthorizationRequest request, AuthorizationDecision decision) {
		if (this.auditPublisher == null) {
			return;
		}
		AuditOutcome outcome = switch (decision.outcome()) {
			case ALLOW -> AuditOutcome.SUCCESS;
			case DENY -> AuditOutcome.DENIED;
			case ABSTAIN -> AuditOutcome.SUCCESS;
		};
		if (decision.outcome() == com.shvmpk.sudarshan.core.authorization.DecisionOutcome.ABSTAIN) {
			return;
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(AuditCategory.POLICY, "POLICY_EVALUATE", outcome)
				.actorId(request.principal().subject())
				.target(request.resource().type() + request.resource().id().map(id -> ":" + id).orElse(""))
				.metadata("action", request.action().name())
				.metadata("outcome", decision.outcome().name())
				.metadata("reasonCodes", decision.reasonCodes().stream().sorted().toList());
			request.tenant().map(TenantContext::tenantId).ifPresent(builder::tenantId);
			request.applicationId().ifPresent(builder::applicationId);
			request.correlationId().ifPresent(builder::correlationId);
			this.auditPublisher.publish(builder.build());
		}
		catch (RuntimeException failure) {
			log.warn("Policy decision audit fallback triggered action={} outcome={} correlationId={}",
					request.action().name(), decision.outcome().name(),
					request.correlationId().map(CorrelationId::value).orElse("none"));
		}
	}

}
