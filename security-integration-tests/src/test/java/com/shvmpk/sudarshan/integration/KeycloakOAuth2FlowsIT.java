package com.shvmpk.sudarshan.integration;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.shvmpk.sudarshan.authentication.jwt.JwtValidationSettings;
import com.shvmpk.sudarshan.authentication.jwt.SudarshanJwtDecoderFactory;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2AuthorizationRequest;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2AuthorizationRequestBuilder;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientAuthenticationMethod;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenResponse;
import com.shvmpk.sudarshan.authentication.oauth2.OidcDiscoveryMetadata;
import com.shvmpk.sudarshan.authentication.oauth2.PkceParameters;
import com.shvmpk.sudarshan.authentication.oauth2.RestClientOAuth2TokenClient;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.keycloak.oidc.KeycloakOidcClientFactory;
import com.shvmpk.sudarshan.keycloak.oidc.KeycloakOidcDiscoveryClient;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end verification of standards-based OAuth 2.0 / OIDC flows against
 * Keycloak 26.8.3 and the environment-parameterized realm bootstrap script.
 */
@Tag("integration")
@Testcontainers
class KeycloakOAuth2FlowsIT {

	private static final String REALM = "oauth2-flows-realm";

	private static final String API_CLIENT_ID = "sudarshan-api";

	private static final String PUBLIC_CLIENT_ID = "sudarshan-web-pkce";

	private static final String SERVICE_CLIENT_ID = "sudarshan-service";

	private static final String SERVICE_CLIENT_SECRET = "test-only-service-secret";

	private static final String TEST_USERNAME = "bob";

	private static final String TEST_PASSWORD = "test-only-password";

	private static final URI REDIRECT_URI = URI.create("http://127.0.0.1:18080/callback");

	private static final Pattern FORM_ACTION_PATTERN = Pattern.compile("action=\"([^\"]+)\"");

	@Container
	static final KeycloakContainer KEYCLOAK = new KeycloakContainer(PinnedImages.KEYCLOAK)
		.withRealmImportFile("keycloak/oauth2-flows-realm-realm.json")
		.withStartupTimeout(Duration.ofMinutes(3));

	@Test
	void authorizationCodePkceRefreshRevocationLogoutAndClientCredentialsWorkEndToEnd() throws Exception {
		String issuer = KEYCLOAK.getIssuerUrl(REALM);
		OidcDiscoveryMetadata metadata = new KeycloakOidcDiscoveryClient().discover(issuer);
		RestClientOAuth2TokenClient tokenClient = new RestClientOAuth2TokenClient();
		JwtDecoder decoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(issuer)
			.jwkSetUri(metadata.jwksUri().toString())
			.audience(API_CLIENT_ID)
			.build());

		OAuth2ClientRegistration publicClient = KeycloakOidcClientFactory.publicClient(
				"web-pkce", metadata, PUBLIC_CLIENT_ID, Set.of("openid", "profile"));

		// Wrong PKCE verifier must fail closed.
		OAuth2AuthorizationRequest wrongVerifierReq = OAuth2AuthorizationRequestBuilder.build(
				publicClient, REDIRECT_URI);
		String wrongVerifierCode = performPkceLogin(wrongVerifierReq);
		SudarshanException pkceFailure = assertThrows(SudarshanException.class,
				() -> tokenClient.exchangeAuthorizationCode(publicClient, wrongVerifierCode, REDIRECT_URI,
						PkceParameters.generate().codeVerifier()));
		assertEquals(SecurityErrorCode.INVALID_OAUTH_REQUEST, pkceFailure.errorCode());

		// Valid Authorization Code + PKCE flow.
		OAuth2AuthorizationRequest authReq = OAuth2AuthorizationRequestBuilder.build(publicClient, REDIRECT_URI);
		String code = performPkceLogin(authReq);
		OAuth2TokenResponse tokens = tokenClient.exchangeAuthorizationCode(
				publicClient, code, REDIRECT_URI, authReq.pkceParameters().codeVerifier());
		Jwt userJwt = decoder.decode(tokens.accessToken());
		assertEquals(issuer, userJwt.getIssuer().toString());
		assertTrue(userJwt.getAudience().contains(API_CLIENT_ID));
		assertTrue(tokens.refreshToken().isPresent());
		assertTrue(tokens.idToken().isPresent());

		// Refresh token rotation.
		String originalRefresh = tokens.refreshToken().orElseThrow();
		OAuth2TokenResponse refreshed = tokenClient.refreshToken(publicClient, originalRefresh, Set.of());
		assertNotNull(decoder.decode(refreshed.accessToken()));
		String rotatedRefresh = refreshed.refreshToken().orElseThrow();
		assertThrows(SudarshanException.class,
				() -> tokenClient.refreshToken(publicClient, originalRefresh, Set.of()));

		// RFC 7009 revocation invalidates the active refresh token.
		tokenClient.revokeToken(publicClient, rotatedRefresh, "refresh_token");
		assertThrows(SudarshanException.class,
				() -> tokenClient.refreshToken(publicClient, rotatedRefresh, Set.of()));

		// OIDC back-channel logout invalidates a fresh session's refresh token.
		OAuth2AuthorizationRequest logoutReq = OAuth2AuthorizationRequestBuilder.build(publicClient, REDIRECT_URI);
		String logoutCode = performPkceLogin(logoutReq);
		OAuth2TokenResponse logoutTokens = tokenClient.exchangeAuthorizationCode(
				publicClient, logoutCode, REDIRECT_URI, logoutReq.pkceParameters().codeVerifier());
		String logoutRefresh = logoutTokens.refreshToken().orElseThrow();
		tokenClient.logout(publicClient, logoutRefresh);
		assertThrows(SudarshanException.class,
				() -> tokenClient.refreshToken(publicClient, logoutRefresh, Set.of()));

		// Confidential service-to-service Client Credentials flow.
		OAuth2ClientRegistration serviceClient = KeycloakOidcClientFactory.confidentialClient(
				"service-s2s", metadata, SERVICE_CLIENT_ID, SERVICE_CLIENT_SECRET,
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of("openid"));
		OAuth2TokenResponse serviceTokens = tokenClient.clientCredentials(serviceClient, Set.of());
		Jwt serviceJwt = decoder.decode(serviceTokens.accessToken());
		assertEquals(issuer, serviceJwt.getIssuer().toString());
		assertTrue(serviceJwt.getAudience().contains(API_CLIENT_ID));
		assertEquals(SERVICE_CLIENT_ID, serviceJwt.getClaimAsString("azp"));
	}

	@Test
	void legacyInsecurePasswordAndImplicitFlowsAreRejectedByKeycloak() throws Exception {
		String issuer = KEYCLOAK.getIssuerUrl(REALM);
		OidcDiscoveryMetadata metadata = new KeycloakOidcDiscoveryClient().discover(issuer);
		HttpClient client = HttpClient.newBuilder()
			.followRedirects(HttpClient.Redirect.NEVER)
			.connectTimeout(Duration.ofSeconds(5))
			.build();

		String passwordForm = "grant_type=password&client_id=" + encode(PUBLIC_CLIENT_ID)
				+ "&username=" + encode(TEST_USERNAME)
				+ "&password=" + encode(TEST_PASSWORD);
		HttpResponse<String> passwordResponse = client.send(HttpRequest.newBuilder(metadata.tokenEndpoint())
			.header("Content-Type", "application/x-www-form-urlencoded")
			.POST(HttpRequest.BodyPublishers.ofString(passwordForm))
			.build(), HttpResponse.BodyHandlers.ofString());
		assertEquals(400, passwordResponse.statusCode());
		assertFalse(passwordResponse.body().contains("access_token"));

		String implicitUrl = metadata.authorizationEndpoint()
				+ "?response_type=token&client_id=" + encode(PUBLIC_CLIENT_ID)
				+ "&redirect_uri=" + encode(REDIRECT_URI.toString())
				+ "&scope=openid";
		HttpResponse<String> implicitResponse = client.send(
				HttpRequest.newBuilder(URI.create(implicitUrl)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
		String location = implicitResponse.headers().firstValue("Location").orElse("");
		assertTrue(implicitResponse.statusCode() == 400 || location.contains("error="),
				() -> "implicit flow must be rejected, got status=" + implicitResponse.statusCode());
	}

	@Test
	void bootstrapScriptRequiresEnvironmentSecretsAndRendersValidJsonWithoutLeaking(@TempDir Path tempDir)
			throws Exception {
		Path script = resolveRoot().resolve("docker/keycloak/bootstrap-realm.sh");
		Path output = tempDir.resolve("rendered-realm.json");

		ProcessBuilder missingEnv = new ProcessBuilder("sh", script.toString());
		missingEnv.environment().remove("SUDARSHAN_SERVICE_CLIENT_SECRET");
		missingEnv.environment().put("OUTPUT_FILE", output.toString());
		missingEnv.redirectErrorStream(true);
		Process missingProcess = missingEnv.start();
		String missingOutput = new String(missingProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		assertEquals(1, missingProcess.waitFor());
		assertTrue(missingOutput.contains("Missing required environment variable"));

		String specialSecret = "s3cr\"et/&value=1";
		ProcessBuilder render = new ProcessBuilder("sh", script.toString());
		Map<String, String> env = render.environment();
		env.put("SUDARSHAN_REALM", "local-dev");
		env.put("SUDARSHAN_API_CLIENT_ID", "local-api");
		env.put("SUDARSHAN_PUBLIC_CLIENT_ID", "local-web");
		env.put("SUDARSHAN_PUBLIC_REDIRECT_URI", "http://localhost:8080/callback");
		env.put("SUDARSHAN_PUBLIC_WEB_ORIGIN", "http://localhost:8080");
		env.put("SUDARSHAN_SERVICE_CLIENT_ID", "local-svc");
		env.put("SUDARSHAN_SERVICE_CLIENT_SECRET", specialSecret);
		env.put("SUDARSHAN_SSL_REQUIRED", "external");
		env.put("OUTPUT_FILE", output.toString());
		render.redirectErrorStream(true);
		Process renderProcess = render.start();
		String renderOutput = new String(renderProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		assertEquals(0, renderProcess.waitFor(), () -> "bootstrap failed: " + renderOutput);
		assertFalse(renderOutput.contains(specialSecret), "bootstrap script must never print secrets");

		String rendered = Files.readString(output);
		assertFalse(rendered.contains("__SUDARSHAN_"));
		assertTrue(rendered.contains("\"realm\": \"local-dev\""));
		assertTrue(rendered.contains("\"implicitFlowEnabled\": false"));
		assertTrue(rendered.contains("\"directAccessGrantsEnabled\": false"));
		assertTrue(rendered.contains("\"fullScopeAllowed\": false"));
	}

	private static String performPkceLogin(OAuth2AuthorizationRequest authRequest) throws Exception {
		HttpClient client = HttpClient.newBuilder()
			.followRedirects(HttpClient.Redirect.NEVER)
			.connectTimeout(Duration.ofSeconds(5))
			.build();

		HttpResponse<String> loginPage = client.send(
				HttpRequest.newBuilder(authRequest.authorizationUri()).GET().build(),
				HttpResponse.BodyHandlers.ofString());
		assertEquals(200, loginPage.statusCode(), "expected Keycloak login form");
		Matcher matcher = FORM_ACTION_PATTERN.matcher(loginPage.body());
		assertTrue(matcher.find(), "login form action not found");
		String actionUrl = matcher.group(1).replace("&amp;", "&");
		String cookieHeader = loginPage.headers().allValues("Set-Cookie").stream()
			.map(header -> header.split(";", 2)[0].trim())
			.filter(pair -> !pair.isEmpty())
			.collect(java.util.stream.Collectors.joining("; "));

		String form = "username=" + encode(TEST_USERNAME) + "&password=" + encode(TEST_PASSWORD) + "&credentialId=";
		HttpRequest.Builder submitBuilder = HttpRequest.newBuilder(URI.create(actionUrl))
			.header("Content-Type", "application/x-www-form-urlencoded")
			.POST(HttpRequest.BodyPublishers.ofString(form));
		if (!cookieHeader.isEmpty()) {
			submitBuilder.header("Cookie", cookieHeader);
		}
		HttpResponse<String> loginSubmit = client.send(submitBuilder.build(), HttpResponse.BodyHandlers.ofString());
		assertEquals(302, loginSubmit.statusCode(), "expected redirect back to client callback");
		URI location = URI.create(loginSubmit.headers().firstValue("Location").orElseThrow());
		Map<String, String> query = parseQuery(location.getRawQuery());
		assertEquals(authRequest.state(), query.get("state"));
		String code = query.get("code");
		assertNotNull(code);
		return code;
	}

	private static Map<String, String> parseQuery(String rawQuery) {
		Map<String, String> params = new LinkedHashMap<>();
		if (rawQuery == null || rawQuery.isBlank()) {
			return params;
		}
		for (String pair : rawQuery.split("&")) {
			String[] parts = pair.split("=", 2);
			String key = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
			String value = (parts.length == 2) ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "";
			params.put(key, value);
		}
		return params;
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	private static Path resolveRoot() {
		String configured = System.getProperty("sudarshan.root");
		if (configured != null && !configured.isBlank()) {
			return Path.of(configured).toAbsolutePath().normalize();
		}
		Path current = Path.of("").toAbsolutePath().normalize();
		while (current != null) {
			if (Files.isRegularFile(current.resolve("pom.xml"))
					&& Files.isDirectory(current.resolve("docker"))) {
				return current;
			}
			current = current.getParent();
		}
		throw new IllegalStateException("Unable to locate Sudarshan root");
	}

}
