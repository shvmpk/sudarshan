package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeycloakGroupConverterTest {

	@Test
	void extractsTrimmedDeduplicatedGroupsFromDefaultClaim() {
		Jwt jwt = jwt().claim("groups",
				Arrays.asList(" customer-admins ", "support", "customer-admins", " ", null, 7))
			.build();

		KeycloakGroupConverter converter = new KeycloakGroupConverter();

		assertEquals(List.of("customer-admins", "support"), List.copyOf(converter.convert(jwt)));
	}

	@Test
	void supportsCustomGroupClaimAndIgnoresMissingOrMalformedValues() {
		KeycloakGroupConverter converter = new KeycloakGroupConverter("  custom_groups  ");

		assertEquals(List.of("group-a"), List.copyOf(
				converter.convert(jwt().claim("custom_groups", List.of("group-a")).build())));
		assertTrue(converter.convert(jwt().claim("custom_groups", "group-a").build()).isEmpty());
		assertTrue(converter.convert(jwt().claim("groups", List.of("group-a")).build()).isEmpty());
		assertTrue(converter.convert(jwt().build()).isEmpty());
	}

	@Test
	void rejectsBlankClaimNames() {
		assertThrows(IllegalArgumentException.class, () -> new KeycloakGroupConverter(null));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakGroupConverter(" "));
	}

	private static Jwt.Builder jwt() {
		return Jwt.withTokenValue("raw-token-value").header("typ", "JWT").subject("alice");
	}
}
