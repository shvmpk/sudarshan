package com.shvmpk.sudarshan.policy.opa;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;

/**
 * {@link PolicyEngine} delegating decisions to Open Policy Agent (OPA).
 *
 * <p>
 * Builds a minimal, non-sensitive input payload without raw tokens, passwords, or
 * secrets. Any OPA outage, timeout, non-2xx response, missing result, or non-boolean
 * response fails closed with {@link PolicyReasonCodes#POLICY_ENGINE_UNAVAILABLE}.
 * </p>
 */
public final class OpaPolicyEngine implements PolicyEngine {

	private final OpaPolicyClient client;

	private final String decisionPath;

	/**
	 * Creates an OPA engine using the default decision path.
	 * @param client OPA HTTP client
	 */
	public OpaPolicyEngine(OpaPolicyClient client) {
		this(client, OpaPolicyClient.DEFAULT_DECISION_PATH);
	}

	/**
	 * Creates an OPA engine targeting a validated decision path.
	 * @param client OPA HTTP client
	 * @param decisionPath path starting with {@code /v1/data/}
	 */
	public OpaPolicyEngine(OpaPolicyClient client, String decisionPath) {
		this.client = Objects.requireNonNull(client, "client must not be null");
		this.decisionPath = OpaPolicyClient.validateDecisionPath(decisionPath);
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			Map<String, Object> input = toInput(request);
			Optional<Boolean> result = this.client.evaluateDecision(this.decisionPath, input);
			if (result.isEmpty()) {
				return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE);
			}
			return result.get() ? AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED)
					: AuthorizationDecision.deny(PolicyReasonCodes.POLICY_DENIED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(PolicyReasonCodes.POLICY_EVALUATION_FAILED);
		}
	}

	private static Map<String, Object> toInput(AuthorizationRequest request) {
		AuthenticationContext principal = request.principal();
		Map<String, Object> principalMap = new LinkedHashMap<>();
		principalMap.put("subject", principal.subject());
		principal.issuer().ifPresent(value -> principalMap.put("issuer", value));
		principal.clientId().ifPresent(value -> principalMap.put("clientId", value));
		principalMap.put("roles", principal.roles().stream().sorted().toList());
		principalMap.put("groups", principal.groups().stream().sorted().toList());
		principalMap.put("attributes", sanitizeAttributes(principal.attributes()));

		Map<String, Object> resourceMap = new LinkedHashMap<>();
		resourceMap.put("type", request.resource().type());
		request.resource().id().ifPresent(value -> resourceMap.put("id", value));

		List<String> permissions = request.requiredPermissions().stream().map(Permission::name).sorted().toList();

		Map<String, Object> input = new LinkedHashMap<>();
		input.put("principal", principalMap);
		input.put("resource", resourceMap);
		input.put("action", request.action().name());
		input.put("permissions", permissions);
		request.tenant().map(TenantContext::tenantId).ifPresent(value -> input.put("tenantId", value));
		request.applicationId().ifPresent(value -> input.put("applicationId", value));
		request.correlationId().map(CorrelationId::value).ifPresent(value -> input.put("correlationId", value));
		input.put("attributes", sanitizeAttributes(request.attributes()));
		return input;
	}

	private static Map<String, Object> sanitizeAttributes(Map<String, Object> attributes) {
		Map<String, Object> safe = new LinkedHashMap<>();
		for (Map.Entry<String, Object> entry : attributes.entrySet()) {
			String key = entry.getKey();
			String lower = key.toLowerCase(java.util.Locale.ROOT);
			if (lower.contains("password") || lower.contains("secret") || lower.contains("token")
					|| lower.contains("credential") || lower.contains("authorization")) {
				continue;
			}
			Object value = entry.getValue();
			if (value instanceof String || value instanceof Number || value instanceof Boolean
					|| value instanceof java.time.Instant || value instanceof java.util.Collection<?>
					|| value instanceof Map<?, ?>) {
				safe.put(key, (value instanceof java.time.Instant instant) ? instant.toString() : value);
			}
		}
		return safe;
	}

}
