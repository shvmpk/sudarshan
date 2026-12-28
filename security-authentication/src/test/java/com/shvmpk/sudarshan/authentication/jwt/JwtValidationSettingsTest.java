package com.shvmpk.sudarshan.authentication.jwt;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtValidationSettingsTest {

	private static final String ISSUER = "https://keycloak.example.test/realms/customer-realm";

	@Test
	void builderSuppliesSecureDefaultsAndValidatesAlgorithms() {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.build();

		assertEquals(ISSUER, settings.issuer());
		assertNull(settings.jwkSetUri());
		assertEquals(List.of("customer-api"), settings.audiences());
		assertEquals(List.of("RS256"), settings.allowedAlgorithms());
		assertEquals(Set.of(SignatureAlgorithm.RS256), settings.signatureAlgorithms());
		assertEquals(List.of("sub", "exp"), settings.requiredClaims());
		assertEquals(List.of("JWT", "at+jwt"), settings.allowedTokenTypes());
		assertEquals("Bearer", settings.tokenType());
		assertEquals(Duration.ofSeconds(30), settings.clockSkew());
		assertTrue(settings.toString().contains("issuerConfigured=true"));
		assertTrue(settings.toString().contains("jwkSetUriConfigured=false"));
	}

	@Test
	void allowedAlgorithmsAreNormalizedAndResolvedToSpringSignatureAlgorithms() {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.jwkSetUri("  https://keycloak.example.test/jwks  ")
			.allowedAlgorithms(List.of("rs256", "ES384", "ps512", "RS256"))
			.build();

		assertEquals("https://keycloak.example.test/jwks", settings.jwkSetUri());
		assertEquals(List.of("RS256", "ES384", "PS512"), settings.allowedAlgorithms());
		assertEquals(
				new LinkedHashSet<>(
						List.of(SignatureAlgorithm.RS256, SignatureAlgorithm.ES384, SignatureAlgorithm.PS512)),
				settings.signatureAlgorithms());
	}

	@Test
	void collectionsAndAlgorithmsAreImmutableAndRedacted() {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(ISSUER)
			.jwkSetUri("https://keycloak.example.test/jwks/secret-path")
			.audience("customer-api")
			.requiredClaims(List.of("sub", "exp", "tenant_id"))
			.allowedTokenTypes(List.of("JWT"))
			.tokenType("Bearer")
			.build();

		assertThrows(UnsupportedOperationException.class, () -> settings.audiences().add("other"));
		assertThrows(UnsupportedOperationException.class, () -> settings.requiredClaims().add("other"));
		assertThrows(UnsupportedOperationException.class, () -> settings.allowedAlgorithms().add("ES256"));
		assertThrows(UnsupportedOperationException.class, () -> settings.allowedTokenTypes().add("other"));
		assertThrows(UnsupportedOperationException.class, () -> settings.signatureAlgorithms().clear());

		String text = settings.toString();
		assertTrue(text.contains("issuerConfigured=true"));
		assertTrue(text.contains("jwkSetUriConfigured=true"));
		assertTrue(text.contains("clockSkew=PT30S"));
		assertFalse(text.contains("keycloak.example.test"));
		assertFalse(text.contains("secret-path"));
		assertFalse(text.contains("customer-api"));
	}

	@Test
	void invalidSettingsFailEagerlyWithoutEchoingSensitiveValues() {
		List<JwtValidationSettings.Builder> invalidBuilders = new ArrayList<>();
		invalidBuilders.add(JwtValidationSettings.builder().audience("customer-api"));
		invalidBuilders.add(JwtValidationSettings.builder().issuer("   ").audience("customer-api"));
		invalidBuilders.add(JwtValidationSettings.builder().issuer(ISSUER));
		invalidBuilders.add(JwtValidationSettings.builder().issuer(ISSUER).audience(" "));
		invalidBuilders
			.add(JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").allowedAlgorithms(List.of()));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.allowedAlgorithms(List.of("none")));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.allowedAlgorithms(List.of("HS256")));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.allowedAlgorithms(List.of("EdDSA")));
		invalidBuilders.add(
				JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").requiredClaims(List.of("sub")));
		invalidBuilders.add(
				JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").requiredClaims(List.of("exp")));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.requiredClaims(List.of("sub", "exp", " ")));
		invalidBuilders
			.add(JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").allowedTokenTypes(List.of()));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.allowedTokenTypes(Arrays.asList("JWT", null)));
		invalidBuilders.add(JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").tokenType(" "));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.clockSkew(Duration.ofSeconds(-1)));
		invalidBuilders.add(JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.clockSkew(Duration.ofSeconds(301)));
		invalidBuilders.add(JwtValidationSettings.builder().issuer(ISSUER).audience("customer-api").clockSkew(null));

		for (JwtValidationSettings.Builder builder : invalidBuilders) {
			IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, builder::build);
			assertNotNullMessage(ex);
			assertFalse(ex.getMessage().contains(ISSUER));
			assertFalse(ex.getMessage().contains("customer-api"));
		}
	}

	@Test
	void maximumClockSkewIsInclusiveAndBlankJwkSetUriIsTreatedAsUnset() {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.jwkSetUri("   ")
			.clockSkew(Duration.ofMinutes(5))
			.build();

		assertNull(settings.jwkSetUri());
		assertEquals(Duration.ofMinutes(5), settings.clockSkew());

		JwtValidationSettings zeroSkew = JwtValidationSettings.builder()
			.issuer(ISSUER)
			.audience("customer-api")
			.clockSkew(Duration.ZERO)
			.build();
		assertEquals(Duration.ZERO, zeroSkew.clockSkew());
	}

	private static void assertNotNullMessage(IllegalArgumentException ex) {
		assertTrue(ex.getMessage() != null && !ex.getMessage().isBlank());
	}

}
