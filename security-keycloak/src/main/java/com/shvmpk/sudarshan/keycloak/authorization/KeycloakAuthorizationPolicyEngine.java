package com.shvmpk.sudarshan.keycloak.authorization;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;

/**
 * {@link PolicyEngine} backed by Keycloak Authorization Services (UMA ticket decision
 * mode). Fails closed when the subject token or Keycloak endpoint is unavailable or
 * returns an unexpected response.
 */
public final class KeycloakAuthorizationPolicyEngine implements PolicyEngine {

	public static final String POLICY_ALLOWED = "POLICY_ALLOWED";

	public static final String POLICY_DENIED = "POLICY_DENIED";

	public static final String POLICY_ENGINE_UNAVAILABLE = "POLICY_ENGINE_UNAVAILABLE";

	private final KeycloakAuthorizationServicesClient client;

	private final SubjectAccessTokenProvider tokenProvider;

	public KeycloakAuthorizationPolicyEngine(KeycloakAuthorizationServicesClient client,
			SubjectAccessTokenProvider tokenProvider) {
		this.client = Objects.requireNonNull(client, "client must not be null");
		this.tokenProvider = Objects.requireNonNull(tokenProvider, "tokenProvider must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			Optional<String> token = this.tokenProvider.currentAccessToken();
			if (token == null || token.isEmpty() || token.get().isBlank()) {
				return AuthorizationDecision.deny(POLICY_ENGINE_UNAVAILABLE);
			}
			String resource = request.resource()
				.id()
				.map(id -> request.resource().type() + ":" + id)
				.orElse(request.resource().type());
			String permission = resource + "#" + request.action().name();
			Optional<Boolean> decision = this.client.evaluateDecision(token.get(), permission);
			if (decision.isEmpty()) {
				return AuthorizationDecision.deny(POLICY_ENGINE_UNAVAILABLE);
			}
			return decision.get() ? AuthorizationDecision.allow(POLICY_ALLOWED)
					: AuthorizationDecision.deny(POLICY_DENIED);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(POLICY_ENGINE_UNAVAILABLE);
		}
	}

}
