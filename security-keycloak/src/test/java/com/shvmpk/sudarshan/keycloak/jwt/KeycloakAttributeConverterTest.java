package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeycloakAttributeConverterTest {

	@Test
	void defaultsToOperationalClaimsOnlyAndExcludesTokenOrSecretClaims() {
		Jwt jwt = jwt()
			.claim("acr", "1")
			.claim("amr", List.of("pwd", "otp", " ", 1))
			.claim("scope", "openid customer.read")
			.claim("jti", "secret-jti")
			.claim("sid", "secret-session")
			.claim("custom_secret", "do-not-copy")
			.claim("client_secret", "do-not-copy")
			.claim("sub", "alice")
			.build();

		Map<String, Object> attributes = new KeycloakAttributeConverter().convert(jwt);

		assertEquals(Map.of("acr", "1", "amr", List.of("pwd", "otp"), "scope", "openid customer.read"),
				attributes);
		assertTrue(attributes instanceof LinkedHashMap<String, Object>);
	}

	@Test
	@SuppressWarnings("unchecked")
	void supportsExplicitAllowlistAndSupportedValueTypes() {
		Jwt jwt = jwt()
			.claim("tenant_tier", "gold")
			.claim("blank", "   ")
			.claim("attempts", 3)
			.claim("mfa_completed", true)
			.claim("permissions", Arrays.asList("read", " ", null, 9, "write"))
			.claim("empty_list", List.of(" "))
			.claim("nested", Map.of("key", "value"))
			.build();

		KeycloakAttributeConverter converter = new KeycloakAttributeConverter(
				Arrays.asList(" tenant_tier ", "tenant_tier", "blank", "attempts", "mfa_completed", "permissions",
						"empty_list", "nested", null, " "));

		Map<String, Object> attributes = converter.convert(jwt);

		assertEquals(List.of("tenant_tier", "attempts", "mfa_completed", "permissions"),
				List.copyOf(attributes.keySet()));
		assertEquals("gold", attributes.get("tenant_tier"));
		assertEquals(3, attributes.get("attempts"));
		assertEquals(true, attributes.get("mfa_completed"));
		assertEquals(List.of("read", "write"), attributes.get("permissions"));
		assertThrows(UnsupportedOperationException.class,
				() -> ((List<Object>) attributes.get("permissions")).add("x"));
	}

	@Test
	void returnsEmptyMapWhenAllowlistedClaimsAreMissing() {
		KeycloakAttributeConverter converter = new KeycloakAttributeConverter(List.of("acr"));
		assertTrue(converter.convert(jwt().build()).isEmpty());
	}

	@Test
	void rejectsEmptyOrBlankClaimAllowlist() {
		assertThrows(IllegalArgumentException.class, () -> new KeycloakAttributeConverter((List<String>) null));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakAttributeConverter(List.of()));
		assertThrows(IllegalArgumentException.class,
				() -> new KeycloakAttributeConverter(Arrays.asList(" ", null)));
	}

	private static Jwt.Builder jwt() {
		return Jwt.withTokenValue("raw-token-value").header("typ", "JWT").subject("alice");
	}
}
