package com.shvmpk.sudarshan.integration;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.shvmpk.sudarshan.authentication.jwt.IssuerRoutingJwtDecoder;
import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;
import com.shvmpk.sudarshan.authentication.jwt.JwtValidationSettings;
import com.shvmpk.sudarshan.authentication.jwt.SudarshanJwtDecoderFactory;
import com.shvmpk.sudarshan.autoconfigure.SudarshanAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanJwtAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakAttributeConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakGroupConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakRoleConverter;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end JWT validation tests against a real Keycloak container and real
 * tokens issued by Keycloak. Realm fixtures are test-only and contain only
 * synthetic users and test credentials.
 */
@Tag("integration")
@Testcontainers
class KeycloakJwtValidationIT {

	private static final String CUSTOMER_REALM = "customer-realm";

	private static final String CUSTOMER_CLIENT = "customer-api";

	private static final String PARTNER_REALM = "partner-realm";

	private static final String PARTNER_CLIENT = "partner-api";

	private static final String EXPIRING_REALM = "expiring-realm";

	private static final String EXPIRING_CLIENT = "expiring-api";

	private static final String TEST_PASSWORD = "test-only-password";

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private static final HttpClient HTTP = HttpClient.newBuilder()
		.connectTimeout(Duration.ofSeconds(5))
		.build();

	@Container
	static final KeycloakContainer KEYCLOAK = new KeycloakContainer(PinnedImages.KEYCLOAK)
		.withRealmImportFiles(
				"keycloak/customer-realm-realm.json",
				"keycloak/partner-realm-realm.json",
				"keycloak/expiring-realm-realm.json")
		.withStartupTimeout(Duration.ofMinutes(3));

	@Test
	void issuerDiscoveryAndExplicitJwkSetDecodeRealAccessTokens() {
		Tokens tokens = tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");

		JwtDecoder discoveryDecoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM))
			.audience(CUSTOMER_CLIENT)
			.build());
		assertInstanceOf(SupplierJwtDecoder.class, discoveryDecoder);

		JwtDecoder explicitDecoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM))
			.jwkSetUri(KEYCLOAK.getJwksUri(CUSTOMER_REALM))
			.audience(CUSTOMER_CLIENT)
			.build());
		assertInstanceOf(NimbusJwtDecoder.class, explicitDecoder);

		Jwt viaDiscovery = discoveryDecoder.decode(tokens.accessToken());
		Jwt viaExplicitJwks = explicitDecoder.decode(tokens.accessToken());

		assertEquals(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM), viaDiscovery.getIssuer().toString());
		assertEquals("JWT", viaDiscovery.getHeaders().get("typ"));
		assertEquals("Bearer", viaDiscovery.getClaimAsString("typ"));
		assertTrue(viaDiscovery.getAudience().contains(CUSTOMER_CLIENT));
		assertFalse(viaDiscovery.getSubject().isBlank());
		assertEquals(viaDiscovery.getSubject(), viaExplicitJwks.getSubject());
		}

	@Test
	void extractsTrustedKeycloakRolesGroupsAndClaimsFromRealToken() {
		Tokens tokens = tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");
		Jwt jwt = decoder(CUSTOMER_REALM, CUSTOMER_CLIENT).decode(tokens.accessToken());

		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(
				List.of(new KeycloakRoleConverter(List.of(CUSTOMER_CLIENT))),
				List.of(new KeycloakGroupConverter()),
				List.of(new KeycloakAttributeConverter()));
		AuthenticationContext context = factory.convert(jwt);

		assertFalse(context.subject().isBlank());
		assertEquals(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM), context.issuer().orElseThrow());
		assertEquals(CUSTOMER_CLIENT, context.clientId().orElseThrow());
		assertTrue(context.roles().containsAll(Set.of("customer-user", "customer-reader")),
				() -> "expected configured realm and client roles but got " + context.roles());
		assertFalse(context.roles().contains("unrelated-admin"),
				"roles for unconfigured clients must never be mapped");
		assertTrue(context.groups().contains("customer-group"),
				() -> "expected group claim but got " + context.groups());
		assertTrue(context.attributes().keySet().stream().allMatch(Set.of("acr", "amr", "scope")::contains),
				() -> "unexpected attributes: " + context.attributes().keySet());
		assertFalse(context.attributes().containsKey("jti"));
		assertFalse(context.attributes().containsKey("sid"));
		Object scope = context.attributes().get("scope");
		assertNotNull(scope);
		assertTrue(scope.toString().contains("openid"));
	}

	@Test
	void multipleRealmsRouteToTheirRealKeycloakIssuers() {
		Tokens customer = tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");
		Tokens partner = tokens(PARTNER_REALM, PARTNER_CLIENT, "bob");

		JwtDecoder customerDecoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM))
			.audience(CUSTOMER_CLIENT)
			.build());
		JwtDecoder partnerDecoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(PARTNER_REALM))
			.audience(PARTNER_CLIENT)
			.build());
		IssuerRoutingJwtDecoder routing = new IssuerRoutingJwtDecoder(Map.of(
				KEYCLOAK.getIssuerUrl(CUSTOMER_REALM), customerDecoder,
				KEYCLOAK.getIssuerUrl(PARTNER_REALM), partnerDecoder));

		assertEquals(Set.of(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM), KEYCLOAK.getIssuerUrl(PARTNER_REALM)),
				routing.issuers());
		Jwt customerJwt = routing.decode(customer.accessToken());
		Jwt partnerJwt = routing.decode(partner.accessToken());
		assertFalse(customerJwt.getSubject().isBlank());
		assertFalse(partnerJwt.getSubject().isBlank());
		assertFalse(customerJwt.getSubject().equals(partnerJwt.getSubject()));
		assertEquals(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM), customerJwt.getIssuer().toString());
		assertEquals(KEYCLOAK.getIssuerUrl(PARTNER_REALM), partnerJwt.getIssuer().toString());
	}

	@Test
	void rejectsRealTokenWithWrongIssuerAudienceOrMissingRequiredClaim() {
		Tokens tokens = tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");
		String issuer = KEYCLOAK.getIssuerUrl(CUSTOMER_REALM);
		String jwksUri = KEYCLOAK.getJwksUri(CUSTOMER_REALM);

		JwtDecoder wrongIssuer = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(issuer + "-wrong")
			.jwkSetUri(jwksUri)
			.audience(CUSTOMER_CLIENT)
			.build());
		assertRejected(wrongIssuer, tokens.accessToken());

		JwtDecoder wrongAudience = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(issuer)
			.jwkSetUri(jwksUri)
			.audience("other-api")
			.build());
		assertRejected(wrongAudience, tokens.accessToken());

		JwtDecoder missingRequiredClaim = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(issuer)
			.jwkSetUri(jwksUri)
			.audience(CUSTOMER_CLIENT)
			.requiredClaims(List.of("sub", "exp", "groups", "tenant_id"))
			.build());
		assertRejected(missingRequiredClaim, tokens.accessToken());
	}

	@Test
	void rejectsTamperedNoneHmacAndIdTokens() throws Exception {
		Tokens tokens = tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice");
		String accessToken = tokens.accessToken();
		JwtDecoder decoder = decoder(CUSTOMER_REALM, CUSTOMER_CLIENT);
		String[] parts = accessToken.split("\\.");

		String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
		int closingBrace = payloadJson.lastIndexOf('}');
		assertTrue(closingBrace > 0);
		String tamperedPayloadJson = payloadJson.substring(0, closingBrace) + ",\"tampered\":\"yes\"}";
		String tamperedPayloadToken = parts[0] + "." + base64Url(tamperedPayloadJson) + "." + parts[2];
		assertRejected(decoder, tamperedPayloadToken);

		char lastSignatureChar = accessToken.charAt(accessToken.length() - 1);
		char replacement = (lastSignatureChar == 'A') ? 'B' : 'A';
		String tamperedSignatureToken = accessToken.substring(0, accessToken.length() - 1) + replacement;
		assertRejected(decoder, tamperedSignatureToken);

		String noneHeader = base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}");
		assertRejected(decoder, noneHeader + "." + parts[1] + ".");

		String hmacHeader = base64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
		String signingInput = hmacHeader + "." + parts[1];
		Mac mac = Mac.getInstance("HmacSHA256");
		mac.init(new SecretKeySpec("test-only-hmac-secret-at-least-32-bytes".getBytes(StandardCharsets.UTF_8),
				"HmacSHA256"));
		String hmacSignature = base64Url(mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8)));
		assertRejected(decoder, signingInput + "." + hmacSignature);

		assertFalse(tokens.idToken().isBlank());
		assertRejected(decoder, tokens.idToken());
	}

	@Test
	void rejectsRealAccessTokenAfterItsKeycloakExpiry() {
		JwtDecoder decoder = SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(EXPIRING_REALM))
			.jwkSetUri(KEYCLOAK.getJwksUri(EXPIRING_REALM))
			.audience(EXPIRING_CLIENT)
			.clockSkew(Duration.ZERO)
			.build());
		Tokens tokens = tokens(EXPIRING_REALM, EXPIRING_CLIENT, "carol");
		Jwt jwt = decoder.decode(tokens.accessToken());
		assertFalse(jwt.getSubject().isBlank());

		Awaitility.await()
			.atMost(Duration.ofSeconds(10))
			.pollInterval(Duration.ofMillis(200))
			.untilAsserted(() -> assertRejected(decoder, tokens.accessToken()));
	}

	@Test
	void autoConfiguredContextValidatesRealTokensFromMultipleRealms() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
					SudarshanJwtAutoConfiguration.class))
			.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
				.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
			.withPropertyValues(
					"enterprise.security.keycloak.server-url=" + KEYCLOAK.getAuthServerUrl(),
					"enterprise.security.keycloak.realm=" + CUSTOMER_REALM,
					"enterprise.security.keycloak.client-id=" + CUSTOMER_CLIENT,
					"enterprise.security.keycloak.issuer-uri=" + KEYCLOAK.getIssuerUrl(CUSTOMER_REALM),
					"enterprise.security.keycloak.clients[0].realm=" + PARTNER_REALM,
					"enterprise.security.keycloak.clients[0].client-id=" + PARTNER_CLIENT,
					"enterprise.security.keycloak.clients[0].issuer-uri=" + KEYCLOAK.getIssuerUrl(PARTNER_REALM))
			.run(context -> {
				assertNull(context.getStartupFailure());
				JwtDecoder decoder = context.getBean(JwtDecoder.class);
				IssuerRoutingJwtDecoder routing = assertInstanceOf(IssuerRoutingJwtDecoder.class, decoder);
				assertEquals(Set.of(KEYCLOAK.getIssuerUrl(CUSTOMER_REALM),
						KEYCLOAK.getIssuerUrl(PARTNER_REALM)), routing.issuers());

				Jwt customerJwt = routing.decode(tokens(CUSTOMER_REALM, CUSTOMER_CLIENT, "alice").accessToken());
				Jwt partnerJwt = routing.decode(tokens(PARTNER_REALM, PARTNER_CLIENT, "bob").accessToken());
				JwtAuthenticationContextFactory factory = context.getBean(JwtAuthenticationContextFactory.class);
				AuthenticationContext customerContext = factory.convert(customerJwt);
				AuthenticationContext partnerContext = factory.convert(partnerJwt);

				assertTrue(customerContext.roles().containsAll(Set.of("customer-user", "customer-reader")));
				assertFalse(customerContext.roles().contains("unrelated-admin"));
				assertTrue(partnerContext.roles().containsAll(Set.of("partner-user", "partner-reader")));
				assertTrue(customerContext.groups().contains("customer-group"));
				assertTrue(partnerContext.groups().contains("partner-group"));
			});
	}

	private static JwtDecoder decoder(String realm, String clientId) {
		return SudarshanJwtDecoderFactory.create(JwtValidationSettings.builder()
			.issuer(KEYCLOAK.getIssuerUrl(realm))
			.jwkSetUri(KEYCLOAK.getJwksUri(realm))
			.audience(clientId)
			.build());
	}

	private static void assertRejected(JwtDecoder decoder, String token) {
		JwtException exception = assertThrows(JwtException.class, () -> decoder.decode(token));
		String message = exception.getMessage();
		assertNotNull(message);
		assertFalse(message.isBlank());
		if (!token.isBlank()) {
			assertFalse(message.contains(token), "exception message must not contain the raw token");
			String[] parts = token.split("\\.");
			if (parts.length > 2 && parts[2].length() > 8) {
				assertFalse(message.contains(parts[2]), "exception message must not contain token signature material");
			}
		}
		assertFalse(message.contains(TEST_PASSWORD));
		assertFalse(message.contains("test-only-hmac-secret"));
	}

	private static Tokens tokens(String realm, String clientId, String username) {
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
		catch (IOException ex) {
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
			JsonNode idTokenNode = json.get("id_token");
			if (accessTokenNode == null || idTokenNode == null) {
				throw new AssertionError("Keycloak token response did not include access_token and id_token");
			}
			String accessToken = accessTokenNode.asString();
			String idToken = idTokenNode.asString();
			if (accessToken == null || accessToken.isBlank() || idToken == null || idToken.isBlank()) {
				throw new AssertionError("Keycloak token response contained blank tokens");
			}
			return new Tokens(accessToken, idToken);
		}
		catch (RuntimeException ex) {
			throw new AssertionError("Keycloak token response was not valid JSON");
		}
	}

	private static String base64Url(String value) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
	}

	private static String base64Url(byte[] value) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
	}

	private record Tokens(String accessToken, String idToken) {

		@Override
		public String toString() {
			return "Tokens[redacted]";
		}

	}

}
