package com.shvmpk.sudarshan.authentication.jwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.JWTClaimsSet;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanJwtDecoderFactoryTest {

	private static final Clock CLOCK = Clock.fixed(JwtTestFixtures.NOW, ZoneOffset.UTC);

	@Test
	void decodesValidRsAndEsTokensFromConfiguredJwks() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY, JwtTestFixtures.EC_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> settings.allowedAlgorithms(List.of("RS256", "ES256")));
			JWTClaimsSet claims = JwtTestFixtures.claims(server.issuer()).build();

			Jwt rsToken = decoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, claims));
			assertEquals("alice", rsToken.getSubject());
			assertEquals(server.issuer(), rsToken.getIssuer().toString());
			assertEquals(List.of("customer-api"), rsToken.getAudience());
			assertEquals("JWT", rsToken.getHeaders().get("typ"));
			assertEquals("Bearer", rsToken.getClaimAsString("typ"));
			Jwt ecToken = decoder.decode(JwtTestFixtures.ecToken(JwtTestFixtures.EC_KEY, claims));
			assertEquals("alice", ecToken.getSubject());
			assertTrue(server.jwksRequests() >= 1, "decoder must fetch the configured JWK Set");
		}
	}

	@Test
	void discoversJwksUriFromOidcDiscoveryWhenNoExplicitJwkSetUriIsConfigured() throws Exception {
		try (JwksTestServer server = new JwksTestServer("discovery", JwtTestFixtures.RSA_KEY)) {
			JwtValidationSettings settings = JwtValidationSettings.builder()
				.issuer(server.issuer())
				.audience("customer-api")
				.build();
			JwtDecoder decoder = SudarshanJwtDecoderFactory.create(settings, CLOCK);
			assertTrue(decoder instanceof org.springframework.security.oauth2.jwt.SupplierJwtDecoder);
			assertEquals(0, server.discoveryRequests(), "discovery must be lazy and avoid network at startup");
			assertEquals(0, server.jwksRequests());

			Jwt jwt = decoder.decode(
					JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.claims(server.issuer()).build()));

			assertEquals("alice", jwt.getSubject());
			assertTrue(server.discoveryRequests() >= 1, "decoder must resolve jwks_uri from discovery");
			assertTrue(server.jwksRequests() >= 1, "decoder must fetch the discovered JWK Set");
		}
	}

	@Test
	void rejectsBadSignatureWithoutLeakingTheTokenOrClaims() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> {
			});
			JWTClaimsSet claims = JwtTestFixtures.claims(server.issuer())
				.claim("secret", "super-secret-claim-value")
				.build();
			String token = JwtTestFixtures.rsaToken(JwtTestFixtures.OTHER_RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
					JWSAlgorithm.RS256, JOSEObjectType.JWT, claims);

			JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
			assertSanitized(ex, token, "super-secret-claim-value", token.split("\\.")[2]);
		}
	}

	@Test
	void rejectsNoneHmacAndDisallowedAlgorithms() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY, JwtTestFixtures.EC_KEY)) {
			JwtDecoder defaultDecoder = decoder(server, settings -> {
			});
			JWTClaimsSet claims = JwtTestFixtures.claims(server.issuer()).build();

			String noneToken = JwtTestFixtures.noneToken(claims);
			String hmacToken = JwtTestFixtures.hmacToken(claims);
			String ecToken = JwtTestFixtures.ecToken(JwtTestFixtures.EC_KEY, claims);
			String rs384Token = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
					JWSAlgorithm.RS384, JOSEObjectType.JWT, claims);

			for (String token : List.of(noneToken, hmacToken, ecToken, rs384Token)) {
				JwtException ex = assertThrows(JwtException.class, () -> defaultDecoder.decode(token));
				assertSanitized(ex, token);
			}

			JwtDecoder rs384Decoder = decoder(server, settings -> settings.allowedAlgorithms(List.of("RS384")));
			assertEquals("alice", rs384Decoder.decode(rs384Token).getSubject());
			assertThrows(JwtException.class, () -> rs384Decoder.decode(ecToken));

			JwtDecoder explicitAlgDecoder = decoder(server, settings -> settings.allowedAlgorithms(List.of("ES256")));
			assertEquals("alice", explicitAlgDecoder.decode(ecToken).getSubject());
			assertThrows(JwtException.class,
					() -> explicitAlgDecoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, claims)));
		}
	}

	@Test
	void rejectsWrongOrMissingIssuerAndAudience() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> {
			});

			JWTClaimsSet wrongIssuer = JwtTestFixtures.claims("https://other.example.test/realms/other").build();
			JWTClaimsSet missingIssuer = JwtTestFixtures.withoutClaim(JwtTestFixtures.claims(server.issuer()).build(),
					"iss");
			JWTClaimsSet wrongAudience = JwtTestFixtures.claims(server.issuer(), "other-api").build();
			JWTClaimsSet missingAudience = JwtTestFixtures.claimsWithoutAudience(server.issuer()).build();

			for (JWTClaimsSet claims : List.of(wrongIssuer, missingIssuer, wrongAudience, missingAudience)) {
				String token = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, claims);
				JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
				assertSanitized(ex, token);
			}

			JWTClaimsSet multiAudience = JwtTestFixtures.claims(server.issuer(), List.of("other-api", "customer-api"))
				.build();
			assertEquals("alice",
					decoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, multiAudience)).getSubject());
			JWTClaimsSet stringAudience = JwtTestFixtures.claims(server.issuer(), "customer-api").build();
			assertEquals("alice",
					decoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, stringAudience)).getSubject());
		}
	}

	@Test
	void enforcesConfiguredClockSkewForExpNotBeforeAndFutureIssuedAt() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> settings.clockSkew(Duration.ofSeconds(30)));

			assertAccepted(decoder, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.minusSeconds(120)))
				.expirationTime(Date.from(JwtTestFixtures.NOW.minusSeconds(30))));
			assertAccepted(decoder, server,
					claims -> claims.notBeforeTime(Date.from(JwtTestFixtures.NOW.plusSeconds(30))));
			assertAccepted(decoder, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.plusSeconds(30))));
			assertAccepted(decoder, server,
					claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.minus(Duration.ofHours(1)))));
			assertAccepted(decoder, server, claims -> claims.notBeforeTime(null));

			assertRejected(decoder, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.minusSeconds(120)))
				.expirationTime(Date.from(JwtTestFixtures.NOW.minusSeconds(31))));
			assertRejected(decoder, server,
					claims -> claims.notBeforeTime(Date.from(JwtTestFixtures.NOW.plusSeconds(31))));
			assertRejected(decoder, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.plusSeconds(31))));

			JwtDecoder zeroSkew = decoder(server, settings -> settings.clockSkew(Duration.ZERO));
			assertAccepted(zeroSkew, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.minusSeconds(60)))
				.expirationTime(Date.from(JwtTestFixtures.NOW)));
			assertRejected(zeroSkew, server, claims -> claims.issueTime(Date.from(JwtTestFixtures.NOW.minusSeconds(60)))
				.expirationTime(Date.from(JwtTestFixtures.NOW.minusSeconds(1))));
		}
	}

	@Test
	void requiresConfiguredClaimsToBePresentAndNonEmpty() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> settings.requiredClaims(List.of("sub", "exp", "groups")));
			JWTClaimsSet valid = JwtTestFixtures.claims(server.issuer()).build();
			assertEquals("alice",
					decoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, valid)).getSubject());

			JWTClaimsSet missingSubject = JwtTestFixtures.withoutClaim(valid, "sub");
			JWTClaimsSet missingExpiry = JwtTestFixtures.withoutClaim(valid, "exp");
			JWTClaimsSet missingGroups = JwtTestFixtures.withoutClaim(valid, "groups");
			JWTClaimsSet blankSubject = JwtTestFixtures.claims(server.issuer()).subject("   ").build();
			JWTClaimsSet emptyGroups = JwtTestFixtures.claims(server.issuer()).claim("groups", List.of()).build();
			JWTClaimsSet blankGroups = JwtTestFixtures.claims(server.issuer()).claim("groups", " ").build();

			for (JWTClaimsSet claims : List.of(missingSubject, missingExpiry, missingGroups, blankSubject, emptyGroups,
					blankGroups)) {
				String token = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, claims);
				JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
				assertSanitized(ex, token);
			}
		}
	}

	@Test
	void enforcesHeaderTypeAndAccessTokenPayloadType() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> {
			});
			JWTClaimsSet claims = JwtTestFixtures.claims(server.issuer()).build();

			assertEquals("alice",
					decoder
						.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
								JWSAlgorithm.RS256, JOSEObjectType.JWT, claims))
						.getSubject());
			assertEquals("alice",
					decoder
						.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
								JWSAlgorithm.RS256, new JOSEObjectType("at+jwt"), claims))
						.getSubject());

			String missingHeaderType = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY,
					JwtTestFixtures.RSA_KEY.getKeyID(), JWSAlgorithm.RS256, null, claims);
			String wrongHeaderType = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY,
					JwtTestFixtures.RSA_KEY.getKeyID(), JWSAlgorithm.RS256, new JOSEObjectType("JOSE"), claims);
			String idHeaderType = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
					JWSAlgorithm.RS256, new JOSEObjectType("ID"), claims);
			for (String token : List.of(missingHeaderType, wrongHeaderType, idHeaderType)) {
				JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
				assertSanitized(ex, token);
			}

			JWTClaimsSet missingPayloadType = JwtTestFixtures.withoutClaim(claims, "typ");
			JWTClaimsSet idPayloadType = JwtTestFixtures.claims(server.issuer()).claim("typ", "ID").build();
			JWTClaimsSet lowercasePayloadType = JwtTestFixtures.claims(server.issuer()).claim("typ", "bearer").build();
			JWTClaimsSet blankPayloadType = JwtTestFixtures.claims(server.issuer()).claim("typ", " ").build();
			for (JWTClaimsSet invalidClaims : List.of(missingPayloadType, idPayloadType, lowercasePayloadType,
					blankPayloadType)) {
				String token = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, invalidClaims);
				JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
				assertSanitized(ex, token);
			}

			JwtDecoder customDecoder = decoder(server,
					settings -> settings.allowedTokenTypes(List.of("at+jwt")).tokenType("access"));
			JWTClaimsSet customClaims = JwtTestFixtures.claims(server.issuer()).claim("typ", "access").build();
			assertEquals("alice",
					customDecoder
						.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, JwtTestFixtures.RSA_KEY.getKeyID(),
								JWSAlgorithm.RS256, new JOSEObjectType("at+jwt"), customClaims))
						.getSubject());
			assertThrows(JwtException.class,
					() -> customDecoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY,
							JwtTestFixtures.RSA_KEY.getKeyID(), JWSAlgorithm.RS256, JOSEObjectType.JWT, customClaims)));
			assertThrows(JwtException.class,
					() -> customDecoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, customClaims)));
		}
	}

	@Test
	void malformedTokensAndNullSettingsFailSafely() throws Exception {
		try (JwksTestServer server = new JwksTestServer("test", JwtTestFixtures.RSA_KEY)) {
			JwtDecoder decoder = decoder(server, settings -> {
			});
			for (String malformed : List.of("", "not-a-jwt", "a.b", "a.b.c.d", "a.b.c",
					JwtTestFixtures.tokenWithRawPayload("not-json"),
					JwtTestFixtures.tokenWithRawPayload("{\"secret\":\"super-secret-claim-value\"}"))) {
				JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(malformed));
				assertSanitized(ex, malformed, "super-secret-claim-value");
			}
		}
		assertThrows(NullPointerException.class, () -> SudarshanJwtDecoderFactory.create(null));
	}

	private static JwtDecoder decoder(JwksTestServer server, Consumer<JwtValidationSettings.Builder> customizer) {
		JwtValidationSettings.Builder builder = JwtValidationSettings.builder()
			.issuer(server.issuer())
			.jwkSetUri(server.jwksUri())
			.audience("customer-api");
		customizer.accept(builder);
		return SudarshanJwtDecoderFactory.create(builder.build(), CLOCK);
	}

	private static void assertAccepted(JwtDecoder decoder, JwksTestServer server,
			Consumer<JWTClaimsSet.Builder> customizer) throws Exception {
		JWTClaimsSet.Builder builder = JwtTestFixtures.claims(server.issuer());
		customizer.accept(builder);
		assertEquals("alice",
				decoder.decode(JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, builder.build())).getSubject());
	}

	private static void assertRejected(JwtDecoder decoder, JwksTestServer server,
			Consumer<JWTClaimsSet.Builder> customizer) throws Exception {
		JWTClaimsSet.Builder builder = JwtTestFixtures.claims(server.issuer());
		customizer.accept(builder);
		String token = JwtTestFixtures.rsaToken(JwtTestFixtures.RSA_KEY, builder.build());
		JwtException ex = assertThrows(JwtException.class, () -> decoder.decode(token));
		assertSanitized(ex, token);
	}

	private static void assertSanitized(JwtException ex, String token, String... secrets) {
		String message = ex.getMessage();
		assertNotNull(message);
		assertFalse(message.isBlank());
		if (token != null && !token.isBlank()) {
			assertFalse(message.contains(token), () -> "exception message leaked the raw token: " + message);
		}
		for (String secret : secrets) {
			assertFalse(message.contains(secret), () -> "exception message leaked secret value: " + message);
		}
		assertFalse(message.contains("JwtTestFixtures"));
	}

}
