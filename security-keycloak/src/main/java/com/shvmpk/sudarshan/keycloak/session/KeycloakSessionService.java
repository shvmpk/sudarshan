package com.shvmpk.sudarshan.keycloak.session;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenClient;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenResponse;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakAdminTransport;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Coordinates token refresh, RFC 7009 revocation, OIDC logout, and Keycloak Admin session
 * termination without introducing a custom token store or logging tokens or secrets.
 */
public final class KeycloakSessionService {

	private static final Logger log = LoggerFactory.getLogger(KeycloakSessionService.class);

	private final OAuth2TokenClient tokenClient;

	private final OAuth2ClientRegistration clientRegistration;

	private final SessionPolicyConfig policy;

	private final KeycloakAdminTransport adminTransport;

	private final AuditPublisher auditPublisher;

	public KeycloakSessionService(OAuth2TokenClient tokenClient, OAuth2ClientRegistration clientRegistration,
			SessionPolicyConfig policy, KeycloakAdminTransport adminTransport, AuditPublisher auditPublisher) {
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
		this.clientRegistration = Objects.requireNonNull(clientRegistration, "clientRegistration must not be null");
		this.policy = Objects.requireNonNull(policy, "policy must not be null");
		this.adminTransport = adminTransport;
		this.auditPublisher = auditPublisher;
	}

	public SessionPolicyConfig policy() {
		return this.policy;
	}

	public OAuth2TokenResponse refreshToken(String refreshToken, Optional<String> actorId, Optional<String> tenantId) {
		try {
			OAuth2TokenResponse response = this.tokenClient.refreshToken(this.clientRegistration, refreshToken,
					java.util.Set.of());
			audit("TOKEN_REFRESH", actorId, tenantId, AuditOutcome.SUCCESS);
			return response;
		}
		catch (RuntimeException failure) {
			audit("TOKEN_REFRESH", actorId, tenantId, AuditOutcome.FAILURE);
			throw failure;
		}
	}

	public void revokeToken(String token, String tokenTypeHint, Optional<String> actorId, Optional<String> tenantId) {
		try {
			this.tokenClient.revokeToken(this.clientRegistration, token, tokenTypeHint);
			audit("TOKEN_REVOKED", actorId, tenantId, AuditOutcome.SUCCESS);
		}
		catch (RuntimeException failure) {
			audit("TOKEN_REVOKED", actorId, tenantId, AuditOutcome.ERROR);
			throw failure;
		}
	}

	public void logout(String refreshToken, Optional<String> actorId, Optional<String> tenantId) {
		if (this.policy.revokeRefreshTokenOnLogout()) {
			try {
				this.tokenClient.revokeToken(this.clientRegistration, refreshToken, "refresh_token");
			}
			catch (RuntimeException failure) {
				log.warn("Refresh token revocation during logout failed");
			}
		}
		try {
			this.tokenClient.logout(this.clientRegistration, refreshToken);
			audit("SESSION_LOGOUT", actorId, tenantId, AuditOutcome.SUCCESS);
		}
		catch (RuntimeException failure) {
			audit("SESSION_LOGOUT", actorId, tenantId, AuditOutcome.ERROR);
			throw failure;
		}
	}

	/**
	 * Terminates all active Keycloak sessions for a user via Admin REST.
	 */
	public void terminateAllUserSessions(String userId, Optional<String> actorId, Optional<String> tenantId) {
		if (this.adminTransport == null) {
			throw new IllegalStateException("Keycloak admin transport is required for session termination");
		}
		Objects.requireNonNull(userId, "userId must not be null");
		this.adminTransport.postNoContent(java.util.List.of("users", userId, "logout"));
		audit("USER_SESSIONS_TERMINATED", actorId, tenantId, AuditOutcome.SUCCESS);
	}

	private void audit(String action, Optional<String> actorId, Optional<String> tenantId, AuditOutcome outcome) {
		if (this.auditPublisher == null) {
			return;
		}
		try {
			AuditEvent.Builder builder = AuditEvent.builder(AuditCategory.SESSION, action, outcome);
			actorId.ifPresent(builder::actorId);
			tenantId.ifPresent(builder::tenantId);
			this.auditPublisher.publish(builder.build());
		}
		catch (RuntimeException failure) {
			log.warn("Session audit fallback triggered action={} outcome={}", action, outcome);
		}
	}

}
