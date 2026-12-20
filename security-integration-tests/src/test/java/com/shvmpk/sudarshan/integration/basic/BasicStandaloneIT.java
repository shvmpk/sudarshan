package com.shvmpk.sudarshan.integration.basic;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

import com.shvmpk.sudarshan.integration.support.PinnedImages;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * End-to-end Basic standalone verification against a real Keycloak container.
 * The minimal starter-only consumer runs with optional modules and optional
 * libraries filtered out, proving real tokens authenticate, deny-by-default
 * holds, and invalid/expired tokens are rejected without optional modules or
 * PostgreSQL, Redis, or OPA.
 */
@Tag("integration")
@Testcontainers
class BasicStandaloneIT {

	private static final String CUSTOMER_REALM = "customer-realm";

	private static final String CUSTOMER_CLIENT = "customer-api";

	private static final String EXPIRING_REALM = "expiring-realm";

	private static final String EXPIRING_CLIENT = "expiring-api";

	private static final String TEST_PASSWORD = "test-only-password";

	private static final String PRIVATE_API = "/api/private";

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private static final HttpClient HTTP = HttpClient.newBuilder()
		.connectTimeout(Duration.ofSeconds(5))
		.build();

	@Container
	static final KeycloakContainer KEYCLOAK = new KeycloakContainer(PinnedImages.KEYCLOAK)
		.withRealmImportFiles(
				"keycloak/customer-realm-realm.json",
				"keycloak/expiring-realm-realm.json")
		.withStartupTimeout(Duration.ofMinutes(3));

	@Test
	void realKeycloakTokenAuthenticatesAndAnonymousOrInvalidTokenRequestsAreDeniedWithBasicOnlyClasspath()
			throws Exception {
		BasicStandaloneSupport.basicConsumerRunner()
			.withPropertyValues(
					"enterprise.security.keycloak.server-url=" + KEYCLOAK.getAuthServerUrl(),
					"enterprise.security.keycloak.realm=" + CUSTOMER_REALM,
					"enterprise.security.keycloak.client-id=" + CUSTOMER_CLIENT,
					"enterprise.security.keycloak.issuer-uri=" + KEYCLOAK.getIssuerUrl(CUSTOMER_REALM))
			.run(context -> {
				assertNull(context.getStartupFailure());
				BasicStandaloneSupport.assertBasicOnlyClasspathAndBeans(context);
				MockMvc mvc = BasicStandaloneSupport.mockMvc(context);

				MockHttpServletResponse anonymous = mvc.perform(get(PRIVATE_API)).andReturn().getResponse();
				BasicStandaloneSupport.assertSafeError(anonymous, 401, "AUTHENTICATION_REQUIRED", PRIVATE_API);
				assertEquals("Bearer", anonymous.getHeader(HttpHeaders.WWW_AUTHENTICATE));

				String accessToken = accessToken(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");
				MockHttpServletResponse authenticated = mvc.perform(get(PRIVATE_API)
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
					.andReturn()
					.getResponse();
				assertEquals(200, authenticated.getStatus());
				assertEquals(tokenSubject(accessToken) + "|SudarshanJwtAuthenticationToken",
						authenticated.getContentAsString());

				String invalidToken = "invalid-token-secret-value";
				MockHttpServletResponse rejected = mvc.perform(get(PRIVATE_API)
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + invalidToken))
					.andReturn()
					.getResponse();
				BasicStandaloneSupport.assertSafeError(rejected, 401, "AUTHENTICATION_FAILED", PRIVATE_API);
				assertTrue(rejected.getContentAsString().indexOf(invalidToken) < 0,
						"error response must not echo bearer token material");
			});
	}

	@Test
	void expiredRealKeycloakTokenIsDenied() {
		BasicStandaloneSupport.basicConsumerRunner()
			.withPropertyValues(
					"enterprise.security.keycloak.server-url=" + KEYCLOAK.getAuthServerUrl(),
					"enterprise.security.keycloak.realm=" + EXPIRING_REALM,
					"enterprise.security.keycloak.client-id=" + EXPIRING_CLIENT,
					"enterprise.security.keycloak.issuer-uri=" + KEYCLOAK.getIssuerUrl(EXPIRING_REALM),
					"enterprise.security.jwt.clock-skew=0s")
			.run(context -> {
				assertNull(context.getStartupFailure());
				BasicStandaloneSupport.assertBasicOnlyClasspathAndBeans(context);
				MockMvc mvc = BasicStandaloneSupport.mockMvc(context);
				String accessToken = accessToken(EXPIRING_REALM, EXPIRING_CLIENT, "carol");

				Awaitility.await()
					.atMost(Duration.ofSeconds(10))
					.pollInterval(Duration.ofMillis(250))
					.untilAsserted(() -> {
						MockHttpServletResponse response = mvc.perform(get(PRIVATE_API)
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
							.andReturn()
							.getResponse();
						BasicStandaloneSupport.assertSafeError(response, 401, "AUTHENTICATION_FAILED", PRIVATE_API);
					});
			});
	}

	private static String tokenSubject(String accessToken) {
		String[] parts = accessToken.split("\\.");
		if (parts.length != 3) {
			throw new AssertionError("Keycloak access token was not a three-part JWT");
		}
		try {
			byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
			JsonNode subject = JSON.readTree(payload).get("sub");
			if (subject == null || subject.asString() == null || subject.asString().isBlank()) {
				throw new AssertionError("Keycloak access token did not contain a subject claim");
			}
			return subject.asString();
		}
		catch (RuntimeException ex) {
			throw new AssertionError("Keycloak access token payload was not valid JSON");
		}
	}

	private static String accessToken(String realm, String clientId, String username) {
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "password");
		form.put("client_id", clientId);
		form.put("username", username);
		form.put("password", TEST_PASSWORD);
		form.put("scope", "openid");
		String requestBody = form.entrySet()
			.stream()
			.map(entry -> URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
					+ URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8))
			.collect(Collectors.joining("&"));
		HttpRequest request = HttpRequest.newBuilder(URI.create(KEYCLOAK.getTokenEndpoint(realm)))
			.timeout(Duration.ofSeconds(10))
			.header("Content-Type", "application/x-www-form-urlencoded")
			.POST(HttpRequest.BodyPublishers.ofString(requestBody))
			.build();
		HttpResponse<String> response;
		try {
			response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
		}
		catch (java.io.IOException ex) {
			throw new AssertionError("Unable to call Keycloak token endpoint for realm " + realm);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new AssertionError("Interrupted while calling Keycloak token endpoint");
		}
		if (response.statusCode() != 200) {
			throw new AssertionError("Keycloak token endpoint returned HTTP " + response.statusCode()
					+ " for realm " + realm + " and client " + clientId);
		}
		try {
			JsonNode json = JSON.readTree(response.body());
			JsonNode accessTokenNode = json.get("access_token");
			if (accessTokenNode == null || accessTokenNode.asString() == null
					|| accessTokenNode.asString().isBlank()) {
				throw new AssertionError("Keycloak token response did not include a usable access token");
			}
			return accessTokenNode.asString();
		}
		catch (RuntimeException ex) {
			throw new AssertionError("Keycloak token response was not valid JSON");
		}
	}

}
