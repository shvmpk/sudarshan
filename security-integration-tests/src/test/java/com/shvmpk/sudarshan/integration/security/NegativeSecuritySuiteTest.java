package com.shvmpk.sudarshan.integration.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.audit.AuditRedactor;
import com.shvmpk.sudarshan.authentication.web.SudarshanCorsConfigurationFactory;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderConfig;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderType;
import com.shvmpk.sudarshan.keycloak.sso.KeycloakSsoService;
import com.shvmpk.sudarshan.authentication.oauth2.PkceParameters;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantIdentifierSanitizer;
import com.shvmpk.sudarshan.multitenancy.resolution.DefaultTenantMembershipValidator;
import com.shvmpk.sudarshan.multitenancy.resolution.HeaderTenantResolver;
import com.shvmpk.sudarshan.multitenancy.resolution.SubdomainTenantResolver;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Attack-resistance, secret-hygiene, and Compose security baseline checks (T8.5, T9.1).
 * Runs without Docker.
 */
class NegativeSecuritySuiteTest {

	private static final Path ROOT = resolveRoot();

	@Test
	void blocksWildcardCorsTenantSpoofingOpenRedirectsSqlInjectionAndTokenLeaks() {
		// Wildcard CORS rejected
		assertThrows(IllegalArgumentException.class,
				() -> SudarshanCorsConfigurationFactory.create(List.of("*"), true));
		assertThrows(IllegalArgumentException.class,
				() -> SudarshanCorsConfigurationFactory.create(List.of("https://*.example.com"), false));

		// Header & subdomain tenant spoofing denied
		AuthenticationContext alice = AuthenticationContext.builder("alice")
			.attributes(Map.of("tenant_id", "tenant-a"))
			.build();
		DefaultTenantMembershipValidator validator = new DefaultTenantMembershipValidator();
		HeaderTenantResolver header = new HeaderTenantResolver("X-Tenant-Id", validator);
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, assertThrows(SudarshanException.class, () -> header
			.resolve(TenantResolutionRequest.builder().authentication(alice).header("X-Tenant-Id", "tenant-b").build()))
			.errorCode());

		SubdomainTenantResolver subdomain = new SubdomainTenantResolver("app.example", validator);
		assertThrows(SudarshanException.class, () -> subdomain.resolve(
				TenantResolutionRequest.builder().authentication(alice).host("evil.tenant-a.app.example").build()));

		// SQL schema injection blocked
		assertThrows(IllegalArgumentException.class,
				() -> TenantIdentifierSanitizer.requireSqlIdentifier("public\"; DROP TABLE users; --"));

		// Cross-tenant IdP discovery & open redirect blocked
		IdentityProviderRegistry idps = new IdentityProviderRegistry();
		idps.register(new IdentityProviderConfig("idp-a", IdentityProviderType.OIDC, "Tenant A OIDC",
				Optional.of("tenant-a"), Optional.of("https://idp-a.example"), true, false, Map.of()));
		assertThrows(SudarshanException.class, () -> idps.requireForTenant("idp-a", Optional.of("tenant-b")));

		KeycloakSsoService sso = new KeycloakSsoService("https://kc.example", "demo", "api",
				Set.of("https://portal.example"), idps);
		assertEquals(SecurityErrorCode.INVALID_OAUTH_REQUEST,
				assertThrows(SudarshanException.class,
						() -> sso.buildLoginUri("https://evil.example/phish", "openid", "s", "n",
								PkceParameters.generate(), Optional.empty(), Optional.empty(), Optional.empty(),
								Optional.empty()))
					.errorCode());

		// Secret/JWT redaction in audit events
		String jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJlMTIzNDU";
		AuditEvent redacted = new AuditRedactor()
			.redact(AuditEvent.builder(AuditCategory.AUTHENTICATION, "AUTH Bearer " + jwt, AuditOutcome.FAILURE)
				.metadata(Map.of("refresh_token", "rt-secret", "password", "pw-secret"))
				.build());
		assertEquals("<redacted>", redacted.metadata().get("refresh_token"));
		assertEquals("<redacted>", redacted.metadata().get("password"));
		assertFalse(redacted.action().contains(jwt));
		assertEquals("tenant-a", TenantContext.of("tenant-a").tenantId());
	}

	@Test
	void composeStackUsesPinnedImagesNoHardcodedSecretsAndNoShellHealthcheckOnOpa() throws IOException {
		String compose = Files.readString(ROOT.resolve("docker/docker-compose.yml"));
		for (String image : List.of(PinnedImages.KEYCLOAK, PinnedImages.POSTGRESQL, PinnedImages.REDIS,
				PinnedImages.OPA, PinnedImages.PROMETHEUS, PinnedImages.GRAFANA)) {
			assertTrue(compose.contains("image: " + image), () -> "docker-compose.yml must pin " + image);
		}
		assertFalse(compose.contains(":latest"), "docker-compose.yml must never use floating :latest tags");
		int opaIndex = compose.indexOf("  opa:");
		int promIndex = compose.indexOf("  prometheus:");
		assertTrue(opaIndex > 0 && promIndex > opaIndex);
		String opaBlock = compose.substring(opaIndex, promIndex);
		assertFalse(opaBlock.contains("healthcheck:"),
				"shell-less OPA static image must not declare an in-container healthcheck");
		assertTrue(compose.contains("${KEYCLOAK_ADMIN_PASSWORD:?"));
		assertTrue(compose.contains("${POSTGRES_PASSWORD:?"));
		assertTrue(compose.contains("${REDIS_PASSWORD:?"));
		assertTrue(compose.contains("${GRAFANA_ADMIN_PASSWORD:?"));
		assertTrue(Files.isRegularFile(ROOT.resolve("docker/.env.example")));
	}

	@Test
	void sampleAppDoesNotDuplicateFrameworkSecurityConfiguration() throws IOException {
		Path exampleSrc = ROOT.resolve("security-example-app/src/main/java");
		try (var stream = Files.walk(exampleSrc)) {
			for (Path file : stream.filter(p -> p.toString().endsWith(".java")).toList()) {
				String source = Files.readString(file);
				assertFalse(source.contains("SecurityFilterChain"),
						() -> file + " must not manually define SecurityFilterChain");
				assertFalse(source.contains("EnableWebSecurity"),
						() -> file + " must not duplicate @EnableWebSecurity");
				assertFalse(source.contains("JwtDecoder"), () -> file + " must not manually configure JwtDecoder");
			}
		}
	}

	private static Path resolveRoot() {
		String configured = System.getProperty("sudarshan.root");
		if (configured != null && !configured.isBlank()) {
			Path p = Path.of(configured).toAbsolutePath().normalize();
			if (Files.isRegularFile(p.resolve("pom.xml"))) {
				return p;
			}
		}
		return Path.of("").toAbsolutePath().normalize();
	}

}
