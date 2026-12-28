package com.shvmpk.sudarshan.keycloak;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientAuthenticationMethod;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenClient;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenResponse;
import com.shvmpk.sudarshan.authentication.oauth2.PkceParameters;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderConfig;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderType;
import com.shvmpk.sudarshan.keycloak.mfa.MfaClaimEvidence;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyRule;
import com.shvmpk.sudarshan.keycloak.session.KeycloakSessionService;
import com.shvmpk.sudarshan.keycloak.session.SessionPolicyConfig;
import com.shvmpk.sudarshan.keycloak.sso.KeycloakSsoService;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EnterpriseIdentityTest {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	@Test
	void mfaPolicyEvaluatorEnforcesAcrAmrAndFreshAuthTimeAndBuildsRfc9470Challenge() {
		MfaPolicyRule rule = new MfaPolicyRule("admin-step-up", Optional.of("tenant-a"), Optional.of("finance"),
				Optional.empty(), Optional.empty(), Optional.of("ADMIN"), Optional.of("/api/admin"),
				Set.of("urn:mfa:loa2"), Set.of("otp"), Optional.of(Duration.ofMinutes(5)));
		MfaPolicyEvaluator evaluator = new MfaPolicyEvaluator(List.of(rule), Clock.fixed(NOW, ZoneOffset.UTC));
		AuthenticationContext admin = AuthenticationContext.builder("alice").roles(List.of("ADMIN")).build();

		// Non-matching path -> not required
		assertTrue(evaluator
			.evaluate(admin, MfaClaimEvidence.fromClaims(Map.of()), Optional.of("tenant-a"), Optional.of("finance"),
					Optional.of("/api/public"))
			.satisfied());

		// Missing MFA claims -> step-up required with RFC 9470 challenge
		var missing = evaluator.evaluate(admin, MfaClaimEvidence.fromClaims(Map.of()), Optional.of("tenant-a"),
				Optional.of("finance"), Optional.of("/api/admin/settings"));
		assertFalse(missing.satisfied());
		assertTrue(missing.toWwwAuthenticateChallenge().contains("insufficient_user_authentication"));
		assertTrue(missing.toWwwAuthenticateChallenge().contains("acr_values=\"urn:mfa:loa2\""));
		assertTrue(missing.toWwwAuthenticateChallenge().contains("max_age=300"));

		// Stale auth_time -> rejected
		var stale = evaluator.evaluate(admin,
				MfaClaimEvidence.fromClaims(Map.of("acr", "urn:mfa:loa2", "amr", List.of("pwd", "otp"), "auth_time",
						NOW.minusSeconds(600).getEpochSecond())),
				Optional.of("tenant-a"), Optional.of("finance"), Optional.of("/api/admin/settings"));
		assertFalse(stale.satisfied());

		// Valid fresh MFA -> satisfied
		var satisfied = evaluator.evaluate(admin,
				MfaClaimEvidence.fromClaims(Map.of("acr", "urn:mfa:loa2", "amr", List.of("pwd", "otp"), "auth_time",
						NOW.minusSeconds(60).getEpochSecond())),
				Optional.of("tenant-a"), Optional.of("finance"), Optional.of("/api/admin/settings"));
		assertTrue(satisfied.required());
		assertTrue(satisfied.satisfied());
	}

	@Test
	void federationRegistryAndSsoServiceIsolateTenantsAndPreventOpenRedirects() {
		IdentityProviderRegistry registry = new IdentityProviderRegistry();
		registry.register(new IdentityProviderConfig("entra-t1", IdentityProviderType.MICROSOFT_ENTRA_ID,
				"Entra Tenant 1", Optional.of("tenant-a"), Optional.of("https://login.microsoftonline.com/t1"), true,
				true, Map.of("oid", "external_id", "department", "department")));
		registry.register(
				new IdentityProviderConfig("google-global", IdentityProviderType.GOOGLE, "Google", Optional.empty(),
						Optional.of("https://accounts.google.com"), true, false, Map.of("sub", "google_sub")));

		assertEquals(2, registry.discoverForTenant(Optional.of("tenant-a")).size());
		assertEquals(1, registry.discoverForTenant(Optional.of("tenant-b")).size());
		assertEquals(SecurityErrorCode.FORBIDDEN, assertThrows(SudarshanException.class,
				() -> registry.requireForTenant("entra-t1", Optional.of("tenant-b")))
			.errorCode());

		Map<String, Object> mapped = registry.validateAndMapClaims("entra-t1", Optional.of("tenant-a"),
				Optional.of("https://login.microsoftonline.com/t1"),
				Map.of("oid", "ext-1", "department", "finance", "unmapped_secret", "drop-me"));
		assertEquals(Map.of("external_id", "ext-1", "department", "finance"), mapped);
		assertEquals(SecurityErrorCode.INVALID_TOKEN,
				assertThrows(SudarshanException.class, () -> registry.validateAndMapClaims("entra-t1",
						Optional.of("tenant-a"), Optional.of("https://evil.example"), Map.of()))
					.errorCode());

		KeycloakSsoService sso = new KeycloakSsoService("https://kc.example.test", "enterprise", "web-app",
				Set.of("https://app.example.test"), registry);
		PkceParameters pkce = PkceParameters.generate();
		URI login = sso.buildLoginUri("https://app.example.test/callback", "openid profile", "st-1", "nc-1", pkce,
				Optional.of("entra-t1"), Optional.of("tenant-a"), Optional.of("urn:mfa:loa2"), Optional.of(300));
		assertTrue(login.toString().contains("kc_idp_hint=entra-t1"));
		assertTrue(login.toString().contains("code_challenge_method=S256"));
		assertTrue(login.toString().contains("acr_values=urn%3Amfa%3Aloa2"));

		// Open redirect blocked
		assertEquals(SecurityErrorCode.INVALID_OAUTH_REQUEST,
				assertThrows(SudarshanException.class, () -> sso.buildLoginUri("https://evil.attacker/steal", "openid",
						"s", "n", pkce, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()))
					.errorCode());

		URI logout = sso.buildSingleLogoutUri("https://app.example.test/signed-out", Optional.of("id-tok"));
		assertTrue(logout.toString().contains("/protocol/openid-connect/logout"));
		assertThrows(SudarshanException.class,
				() -> sso.buildSingleLogoutUri("https://evil.attacker/out", Optional.empty()));
	}

	@Test
	void sessionServiceDelegatesRefreshRevokeAndLogoutAndAuditsWithoutTokens() {
		List<String> calls = new java.util.ArrayList<>();
		OAuth2TokenResponse resp = new OAuth2TokenResponse("access-tok-secret", "Bearer", 300,
				Optional.of("refresh-tok-secret"), Optional.empty(), Optional.of("openid"));
		OAuth2TokenClient client = new OAuth2TokenClient() {
			@Override
			public OAuth2TokenResponse exchangeAuthorizationCode(OAuth2ClientRegistration r, String code,
					URI redirectUri, String verifier) {
				throw new UnsupportedOperationException();
			}

			@Override
			public OAuth2TokenResponse clientCredentials(OAuth2ClientRegistration r, Set<String> scopes) {
				throw new UnsupportedOperationException();
			}

			@Override
			public OAuth2TokenResponse refreshToken(OAuth2ClientRegistration r, String refreshToken,
					Set<String> scopes) {
				calls.add("refresh:" + refreshToken);
				return resp;
			}

			@Override
			public void revokeToken(OAuth2ClientRegistration r, String token, String hint) {
				calls.add("revoke:" + hint);
			}

			@Override
			public void logout(OAuth2ClientRegistration r, String refreshToken) {
				calls.add("logout");
			}
		};
		OAuth2ClientRegistration reg = new OAuth2ClientRegistration("web", URI.create("https://kc.example.test/auth"),
				URI.create("https://kc.example.test/token"), URI.create("https://kc.example.test/logout"),
				URI.create("https://kc.example.test/revoke"), null, "web", "secret-val",
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of());

		java.util.List<AuditEvent> events = new java.util.ArrayList<>();
		KeycloakSessionService sessions = new KeycloakSessionService(client, reg, SessionPolicyConfig.defaults(), null,
				events::add);
		sessions.refreshToken("old-refresh", Optional.of("alice"), Optional.of("tenant-a"));
		sessions.revokeToken("old-refresh", "refresh_token", Optional.of("alice"), Optional.of("tenant-a"));
		sessions.logout("old-refresh", Optional.of("alice"), Optional.of("tenant-a"));

		assertEquals(List.of("refresh:old-refresh", "revoke:refresh_token", "revoke:refresh_token", "logout"), calls);
		assertEquals(3, events.size());
		for (AuditEvent event : events) {
			assertFalse(event.toString().contains("refresh-tok-secret"));
			assertFalse(event.toString().contains("access-tok-secret"));
		}
	}

}
