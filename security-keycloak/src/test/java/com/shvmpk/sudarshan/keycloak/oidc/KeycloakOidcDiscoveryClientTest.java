package com.shvmpk.sudarshan.keycloak.oidc;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientAuthenticationMethod;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OidcDiscoveryMetadata;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeycloakOidcDiscoveryClientTest {

	private HttpServer server;

	private String issuer;

	private volatile int nextStatus = 200;

	private volatile String nextBody;

	@BeforeEach
	void setUp() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		int port = this.server.getAddress().getPort();
		this.issuer = "http://127.0.0.1:" + port + "/realms/demo";
		this.server.createContext("/realms/demo/.well-known/openid-configuration", exchange -> {
			byte[] bytes = this.nextBody.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(this.nextStatus, bytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		});
		this.server.start();
	}

	@AfterEach
	void tearDown() {
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void discoversValidMetadataAndBuildsPublicAndConfidentialClients() {
		this.nextBody = """
				{
				  "issuer": "%s",
				  "authorization_endpoint": "%s/protocol/openid-connect/auth",
				  "token_endpoint": "%s/protocol/openid-connect/token",
				  "jwks_uri": "%s/protocol/openid-connect/certs",
				  "revocation_endpoint": "%s/protocol/openid-connect/revoke",
				  "end_session_endpoint": "%s/protocol/openid-connect/logout"
				}
				""".formatted(this.issuer, this.issuer, this.issuer, this.issuer, this.issuer, this.issuer);

		KeycloakOidcDiscoveryClient client = new KeycloakOidcDiscoveryClient();
		OidcDiscoveryMetadata metadata = client.discover(this.issuer + "/");

		assertEquals(this.issuer, metadata.issuer());
		assertEquals(this.issuer + "/protocol/openid-connect/token", metadata.tokenEndpoint().toString());
		assertTrue(metadata.revocationEndpoint().isPresent());
		assertTrue(metadata.endSessionEndpoint().isPresent());

		OAuth2ClientRegistration pub = KeycloakOidcClientFactory.publicClient("web", metadata, "web-client",
				Set.of("openid"));
		assertFalse(pub.isConfidential());
		OAuth2ClientRegistration conf = KeycloakOidcClientFactory.confidentialClient("svc", metadata, "svc-client",
				"secret-value", OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of());
		assertTrue(conf.isConfidential());
		assertFalse(conf.toString().contains("secret-value"));
		assertThrows(IllegalArgumentException.class, () -> KeycloakOidcClientFactory.confidentialClient(
				"bad", metadata, "svc-client", "secret-value", OAuth2ClientAuthenticationMethod.NONE, Set.of()));

		OAuth2ClientRegistration fromIssuer = KeycloakOidcClientFactory.fromIssuer("fallback", this.issuer,
				"web-client", null, OAuth2ClientAuthenticationMethod.NONE, Set.of("openid"));
		assertEquals(this.issuer + "/protocol/openid-connect/auth", fromIssuer.authorizationEndpoint().toString());
	}

	@Test
	void rejectsIssuerMismatchAndUnavailableDiscoverySafely() {
		this.nextBody = """
				{
				  "issuer": "https://evil.example.test/realms/fake",
				  "authorization_endpoint": "https://evil.example.test/auth",
				  "token_endpoint": "https://evil.example.test/token",
				  "jwks_uri": "https://evil.example.test/certs"
				}
				""";
		KeycloakOidcDiscoveryClient client = new KeycloakOidcDiscoveryClient();
		SudarshanException mismatch = assertThrows(SudarshanException.class, () -> client.discover(this.issuer));
		assertEquals(SecurityErrorCode.INVALID_OAUTH_REQUEST, mismatch.errorCode());
		assertFalse(mismatch.getMessage().contains("evil.example.test"));

		this.nextStatus = 500;
		this.nextBody = "internal-keycloak-error";
		SudarshanException outage = assertThrows(SudarshanException.class, () -> client.discover(this.issuer));
		assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, outage.errorCode());
		assertFalse(outage.getMessage().contains("internal-keycloak-error"));
	}

}
