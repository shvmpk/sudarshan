package com.shvmpk.sudarshan.authentication.jwt;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

/**
 * Shared test-only token signing helpers. Keys are generated in memory for
 * tests and never loaded from production configuration.
 */
final class JwtTestFixtures {

	static final Instant NOW = Instant.parse("2026-12-20T12:00:00Z");

	static final RSAKey RSA_KEY = generateRsa("kid-rsa");

	static final RSAKey OTHER_RSA_KEY = generateRsa("kid-other");

	static final ECKey EC_KEY = generateEc("kid-ec");

	private static final byte[] HMAC_SECRET = "test-only-hmac-secret-at-least-32-bytes".getBytes(StandardCharsets.UTF_8);

	private JwtTestFixtures() {
	}

	static JWTClaimsSet.Builder claims(String issuer) {
		return claims(issuer, "customer-api");
	}

	static JWTClaimsSet.Builder claims(String issuer, String audience) {
		return new JWTClaimsSet.Builder()
			.issuer(issuer)
			.subject("alice")
			.audience(audience)
			.issueTime(Date.from(NOW))
			.notBeforeTime(Date.from(NOW.minusSeconds(10)))
			.expirationTime(Date.from(NOW.plusSeconds(300)))
			.claim("typ", "Bearer")
			.claim("realm_access", Map.of("roles", List.of("customer-user")))
			.claim("groups", List.of("customer-group"));
	}

	static JWTClaimsSet.Builder claims(String issuer, List<String> audiences) {
		return claims(issuer, "customer-api").audience(audiences);
	}

	static JWTClaimsSet.Builder claimsWithoutAudience(String issuer) {
		return new JWTClaimsSet.Builder()
			.issuer(issuer)
			.subject("alice")
			.issueTime(Date.from(NOW))
			.notBeforeTime(Date.from(NOW.minusSeconds(10)))
			.expirationTime(Date.from(NOW.plusSeconds(300)))
			.claim("typ", "Bearer");
	}

	static JWTClaimsSet withoutClaim(JWTClaimsSet claims, String claimName) {
		Map<String, Object> json = new LinkedHashMap<>(claims.toJSONObject());
		json.remove(claimName);
		try {
			return JWTClaimsSet.parse(json);
		}
		catch (java.text.ParseException ex) {
			throw new IllegalStateException(ex);
		}
	}

	static String rsaToken(RSAKey key, JWTClaimsSet claims) {
		return rsaToken(key, key.getKeyID(), JWSAlgorithm.RS256, JOSEObjectType.JWT, claims);
	}

	static String rsaToken(RSAKey key, String headerKeyId, JWSAlgorithm algorithm, JOSEObjectType headerType,
			JWTClaimsSet claims) {
		try {
			JWSHeader.Builder header = new JWSHeader.Builder(algorithm).keyID(headerKeyId);
			if (headerType != null) {
				header.type(headerType);
			}
			SignedJWT jwt = new SignedJWT(header.build(), claims);
			jwt.sign(new RSASSASigner(key));
			return jwt.serialize();
		}
		catch (JOSEException ex) {
			throw new IllegalStateException(ex);
		}
	}

	static String ecToken(ECKey key, JWTClaimsSet claims) {
		try {
			JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
				.keyID(key.getKeyID())
				.type(JOSEObjectType.JWT)
				.build();
			SignedJWT jwt = new SignedJWT(header, claims);
			jwt.sign(new ECDSASigner(key));
			return jwt.serialize();
		}
		catch (JOSEException ex) {
			throw new IllegalStateException(ex);
		}
	}

	static String noneToken(JWTClaimsSet claims) {
		String header = Base64URL.encode("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8))
			.toString();
		String payload = Base64URL.encode(claims.toPayload().toString().getBytes(StandardCharsets.UTF_8))
			.toString();
		return header + "." + payload + ".";
	}

	static String hmacToken(JWTClaimsSet claims) {
		try {
			JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build();
			SignedJWT jwt = new SignedJWT(header, claims);
			jwt.sign(new MACSigner(HMAC_SECRET));
			return jwt.serialize();
		}
		catch (JOSEException ex) {
			throw new IllegalStateException(ex);
		}
	}

	static String tokenWithRawPayload(String payloadJson) {
		String header = java.util.Base64.getUrlEncoder()
			.withoutPadding()
			.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8));
		String payload = java.util.Base64.getUrlEncoder()
			.withoutPadding()
			.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
		return header + "." + payload + ".c2ln";
	}

	private static RSAKey generateRsa(String keyId) {
		try {
			return new RSAKeyGenerator(2048).keyID(keyId).generate();
		}
		catch (JOSEException ex) {
			throw new ExceptionInInitializerError(ex);
		}
	}

	private static ECKey generateEc(String keyId) {
		try {
			return new ECKeyGenerator(Curve.P_256).keyID(keyId).generate();
		}
		catch (JOSEException ex) {
			throw new ExceptionInInitializerError(ex);
		}
	}
}
