package com.shvmpk.sudarshan.authentication.jwt;

import java.time.Clock;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IssuerRoutingJwtDecoderTest {

	private static final Clock CLOCK = Clock.fixed(JwtTestFixtures.NOW, ZoneOffset.UTC);

	@Test
	void routesTokensToTheDecoderForTheirUnverifiedIssuer() throws Exception {
		try (JwksTestServer serverA = new JwksTestServer("realm-a", JwtTestFixtures.RSA_KEY);
				JwksTestServer serverB = new JwksTestServer("realm-b", JwtTestFixtures.OTHER_RSA_KEY)) {
			JwtDecoder decoderA = SudarshanJwtDecoderFactory.create(settings(serverA, "api-a"), CLOCK);
			JwtDecoder decoderB = SudarshanJwtDecoderFactory.create(settings(serverB, "api-b"), CLOCK);
			IssuerRoutingJwtDecoder routing = new IssuerRoutingJwtDecoder(
					Map.of(serverA.issuer(), decoderA, serverB.issuer(), decoderB));

			assertEquals(Set.of(serverA.issuer(), serverB.issuer()), routing.issuers());
			assertEquals("alice",
					routing
						.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY,
								JwtTestFixtures.claims(serverA.issuer(), "api-a").build()))
						.getSubject());
			assertEquals("alice", routing
				.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.OTHER_RSA_KEY,
						JwtTestFixtures.claims(serverB.issuer(), "api-b").build()))
				.getSubject());

			String wrongSignature = JwtTestFixtures.rsaToken(JwtTestFixtures.OTHER_RSA_KEY,
					JwtTestFixtures.RSA_KEY.getKeyID(), com.nimbusds.jose.JWSAlgorithm.RS256,
					com.nimbusds.jose.JOSEObjectType.JWT, JwtTestFixtures.claims(serverA.issuer(), "api-a").build());
			assertThrows(JwtException.class, () -> routing.decode(wrongSignature));

			String wrongAudienceForRoutedDecoder = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY,
					JwtTestFixtures.claims(serverA.issuer(), "api-b").build());
			assertThrows(JwtException.class, () -> routing.decode(wrongAudienceForRoutedDecoder));
		}
	}

	@Test
	void rejectsUnknownIssuerAndMalformedTokensWithSanitizedErrors() {
		Map<String, JwtDecoder> decoders = new LinkedHashMap<>();
		decoders.put("https://issuer.example.test/realms/a", token -> {
			throw new AssertionError("must not be called");
		});
		IssuerRoutingJwtDecoder routing = new IssuerRoutingJwtDecoder(decoders);

		assertBadToken(routing, null);
		assertBadToken(routing, "");
		assertBadToken(routing, "   ");
		assertBadToken(routing, "abc");
		assertBadToken(routing, "a.b");
		assertBadToken(routing, "a.b.c.d");
		assertBadToken(routing, "a.b.");
		assertBadToken(routing, ".");
		assertBadToken(routing, tokenWithPayload("not-json"));
		assertBadToken(routing, tokenWithPayload("{}"));
		assertBadToken(routing, tokenWithPayload("{\"iss\":123}"));
		assertBadToken(routing, tokenWithPayload("{\"iss\":\"   \"}"));
		assertBadToken(routing, tokenWithPayload("{\"iss\":\"https://unknown.example.test/realms/x\"}"));

		BadJwtException ex = assertThrows(BadJwtException.class, () -> routing.decode(
				tokenWithPayload("{\"iss\":\"https://unknown.example.test/realms/x\",\"secret\":\"super-secret\"}")));
		assertEquals("Invalid token", ex.getMessage());
	}

	@Test
	void rejectsInvalidRouterConfiguration() {
		Map<String, JwtDecoder> empty = Map.of();
		assertThrows(IllegalArgumentException.class, () -> new IssuerRoutingJwtDecoder(empty));
		assertThrows(NullPointerException.class, () -> new IssuerRoutingJwtDecoder(null));

		Map<String, JwtDecoder> blankIssuer = new LinkedHashMap<>();
		blankIssuer.put(" ", token -> null);
		assertThrows(IllegalArgumentException.class, () -> new IssuerRoutingJwtDecoder(blankIssuer));

		Map<String, JwtDecoder> nullIssuer = new LinkedHashMap<>();
		nullIssuer.put(null, token -> null);
		assertThrows(NullPointerException.class, () -> new IssuerRoutingJwtDecoder(nullIssuer));

		Map<String, JwtDecoder> nullDecoder = new LinkedHashMap<>();
		nullDecoder.put("https://issuer.example.test/realms/a", null);
		assertThrows(NullPointerException.class, () -> new IssuerRoutingJwtDecoder(nullDecoder));

		Map<String, JwtDecoder> duplicateAfterTrim = new LinkedHashMap<>();
		duplicateAfterTrim.put("https://issuer.example.test/realms/a", token -> null);
		duplicateAfterTrim.put(" https://issuer.example.test/realms/a ", token -> null);
		assertThrows(IllegalArgumentException.class, () -> new IssuerRoutingJwtDecoder(duplicateAfterTrim));
	}

	private static JwtValidationSettings settings(JwksTestServer server, String audience) {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(server.issuer())
			.jwkSetUri(server.jwksUri())
			.audience(audience)
			.build();
		assertTrue(settings.audiences().contains(audience));
		return settings;
	}

	private static void assertBadToken(IssuerRoutingJwtDecoder routing, String token) {
		BadJwtException ex = assertThrows(BadJwtException.class, () -> routing.decode(token));
		assertEquals("Invalid token", ex.getMessage());
	}

	private static String tokenWithPayload(String payloadJson) {
		String header = Base64.getUrlEncoder()
			.withoutPadding()
			.encodeToString("{\"alg\":\"RS256\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
		String payload = Base64.getUrlEncoder()
			.withoutPadding()
			.encodeToString(payloadJson.getBytes(java.nio.charset.StandardCharsets.UTF_8));
		return header + "." + payload + ".c2ln";
	}

}
