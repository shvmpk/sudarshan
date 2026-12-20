package com.shvmpk.sudarshan.authentication.oauth2;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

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

class OAuth2FlowsUnitTest {

	private HttpServer server;

	private URI baseUri;

	private final AtomicReference<String> lastPath = new AtomicReference<>();

	private final AtomicReference<String> lastAuthHeader = new AtomicReference<>();

	private final AtomicReference<String> lastBody = new AtomicReference<>();

	private volatile int nextStatus = 200;

	private volatile String nextBody = "{}";

	@BeforeEach
	void setUp() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.createContext("/", exchange -> {
			this.lastPath.set(exchange.getRequestURI().getPath());
			this.lastAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));
			this.lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
			byte[] bytes = this.nextBody.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(this.nextStatus, bytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		});
		this.server.start();
		this.baseUri = URI.create("http://127.0.0.1:" + this.server.getAddress().getPort());
	}

	@AfterEach
	void tearDown() {
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void pkceEnforcesS256AndRedactsVerifier() {
		PkceParameters pkce = PkceParameters.generate();
		assertEquals("S256", pkce.codeChallengeMethod());
		assertTrue(pkce.codeVerifier().length() >= 43);
		assertFalse(pkce.toString().contains(pkce.codeVerifier()));

		assertThrows(IllegalArgumentException.class,
				() -> new PkceParameters(pkce.codeVerifier(), pkce.codeVerifier(), "plain"));
		assertThrows(IllegalArgumentException.class, () -> PkceParameters.fromVerifier("short"));
		assertThrows(IllegalArgumentException.class,
				() -> PkceParameters.fromVerifier("a".repeat(42) + " "));
	}

	@Test
	void clientRegistrationAndAuthorizationRequestEnforceSafeDefaultsAndRedaction() {
		OAuth2ClientRegistration publicClient = publicRegistration();
		assertFalse(publicClient.isConfidential());
		assertThrows(IllegalArgumentException.class, () -> new OAuth2ClientRegistration(
				"bad-public", this.baseUri, null, this.baseUri.resolve("/token"), null, null,
				"pub", "must-not-have-secret", OAuth2ClientAuthenticationMethod.NONE, Set.of()));
		assertThrows(IllegalArgumentException.class, () -> new OAuth2ClientRegistration(
				"bad-conf", this.baseUri, null, this.baseUri.resolve("/token"), null, null,
				"svc", " ", OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of()));

		OAuth2ClientRegistration confidential = confidentialRegistration(
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
		assertTrue(confidential.isConfidential());
		assertFalse(confidential.toString().contains("super-client-secret"));

		OAuth2AuthorizationRequest request = OAuth2AuthorizationRequestBuilder.build(
				publicClient, URI.create("http://127.0.0.1:8080/callback"));
		String query = request.authorizationUri().getRawQuery();
		assertTrue(query.contains("response_type=code"));
		assertTrue(query.contains("code_challenge_method=S256"));
		assertTrue(query.contains("code_challenge="));
		assertTrue(query.contains("state="));
		assertTrue(query.contains("nonce="));
		assertFalse(query.contains("response_type=token"));
		assertFalse(request.toString().contains(request.state()));
		assertFalse(request.toString().contains(request.nonce()));
		assertFalse(request.toString().contains(request.pkceParameters().codeVerifier()));
	}

	@Test
	void restClientSupportsAuthCodePkceClientCredentialsRefreshRevokeAndLogout() {
		RestClientOAuth2TokenClient client = new RestClientOAuth2TokenClient();
		this.nextBody = """
				{"access_token":"acc-secret","token_type":"Bearer","expires_in":300,"refresh_token":"ref-secret","id_token":"id-secret","scope":"openid"}
				""";

		PkceParameters pkce = PkceParameters.generate();
		OAuth2TokenResponse exchanged = client.exchangeAuthorizationCode(
				publicRegistration(), "auth-code-1", URI.create("http://127.0.0.1:8080/callback"),
				pkce.codeVerifier());
		assertEquals("acc-secret", exchanged.accessToken());
		assertEquals("ref-secret", exchanged.refreshToken().orElseThrow());
		assertFalse(exchanged.toString().contains("acc-secret"));
		assertFalse(exchanged.toString().contains("ref-secret"));
		assertFalse(exchanged.toString().contains("id-secret"));
		assertTrue(this.lastBody.get().contains("grant_type=authorization_code"));
		assertTrue(this.lastBody.get().contains("code_verifier=" + pkce.codeVerifier()));
		assertTrue(this.lastBody.get().contains("client_id=pub-client"));

		OAuth2ClientRegistration basicConf = confidentialRegistration(
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
		client.clientCredentials(basicConf, Set.of("api.read"));
		String expectedBasic = "Basic " + Base64.getEncoder()
			.encodeToString("svc-client:super-client-secret".getBytes(StandardCharsets.UTF_8));
		assertEquals(expectedBasic, this.lastAuthHeader.get());
		assertTrue(this.lastBody.get().contains("grant_type=client_credentials"));
		assertFalse(this.lastBody.get().contains("super-client-secret"));

		OAuth2ClientRegistration postConf = confidentialRegistration(
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_POST);
		client.refreshToken(postConf, "ref-secret", Set.of());
		assertTrue(this.lastBody.get().contains("grant_type=refresh_token"));
		assertTrue(this.lastBody.get().contains("client_secret=super-client-secret"));

		this.nextBody = "";
		client.revokeToken(basicConf, "ref-secret", "refresh_token");
		assertEquals("/revoke", this.lastPath.get());
		assertTrue(this.lastBody.get().contains("token=ref-secret"));
		assertTrue(this.lastBody.get().contains("token_type_hint=refresh_token"));

		client.logout(basicConf, "ref-secret");
		assertEquals("/logout", this.lastPath.get());
		assertTrue(this.lastBody.get().contains("refresh_token=ref-secret"));

		assertThrows(SudarshanException.class, () -> client.clientCredentials(publicRegistration(), Set.of()));
	}

	@Test
	void restClientSanitizesOAuthErrorsAndOutages() {
		RestClientOAuth2TokenClient client = new RestClientOAuth2TokenClient();
		this.nextStatus = 400;
		this.nextBody = "{\"error\":\"invalid_grant\",\"error_description\":\"raw-secret-detail\"}";
		SudarshanException invalid = assertThrows(SudarshanException.class,
				() -> client.refreshToken(publicRegistration(), "bad-ref", Set.of()));
		assertEquals(SecurityErrorCode.INVALID_OAUTH_REQUEST, invalid.errorCode());
		assertFalse(invalid.getMessage().contains("raw-secret-detail"));

		this.nextStatus = 503;
		this.nextBody = "upstream-failure-secret";
		SudarshanException outage = assertThrows(SudarshanException.class,
				() -> client.refreshToken(publicRegistration(), "bad-ref", Set.of()));
		assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, outage.errorCode());
		assertFalse(outage.getMessage().contains("upstream-failure-secret"));

		this.nextStatus = 200;
		this.nextBody = "not-json";
		SudarshanException malformed = assertThrows(SudarshanException.class,
				() -> client.refreshToken(publicRegistration(), "bad-ref", Set.of()));
		assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, malformed.errorCode());
	}

	private OAuth2ClientRegistration publicRegistration() {
		return new OAuth2ClientRegistration(
				"public-web",
				this.baseUri,
				this.baseUri.resolve("/auth"),
				this.baseUri.resolve("/token"),
				this.baseUri.resolve("/revoke"),
				this.baseUri.resolve("/logout"),
				"pub-client",
				null,
				OAuth2ClientAuthenticationMethod.NONE,
				Set.of("openid", "profile"));
	}

	private OAuth2ClientRegistration confidentialRegistration(OAuth2ClientAuthenticationMethod method) {
		return new OAuth2ClientRegistration(
				"service-app",
				this.baseUri,
				this.baseUri.resolve("/auth"),
				this.baseUri.resolve("/token"),
				this.baseUri.resolve("/revoke"),
				this.baseUri.resolve("/logout"),
				"svc-client",
				"super-client-secret",
				method,
				Set.of("openid"));
	}

}
