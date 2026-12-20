package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeycloakRoleConverterTest {

	@Test
	void extractsRealmRolesAndOnlyConfiguredClientRoles() {
		Map<String, Object> allowedClient = new LinkedHashMap<>();
		allowedClient.put("roles", List.of("customer-user", "customer-user", " "));
		Map<String, Object> skippedClient = new LinkedHashMap<>();
		skippedClient.put("roles", List.of("admin"));
		Map<String, Object> resourceAccess = new LinkedHashMap<>();
		resourceAccess.put("customer-api", allowedClient);
		resourceAccess.put("customer-portal", Map.of("roles", List.of("portal-user")));
		resourceAccess.put("admin-cli", skippedClient);
		resourceAccess.put("invalid", "not-a-map");
		resourceAccess.put("customer-api-broken", Map.of("roles", "not-a-list"));
		resourceAccess.put("customer-api-mixed", Map.of("roles", Arrays.asList("customer-admin", 42, null, " ")));

		Map<String, Object> realmAccess = new LinkedHashMap<>();
		realmAccess.put("roles", Arrays.asList("customer-user", "offline_access", 42, null, " "));

		Jwt jwt = jwt()
			.claim("realm_access", realmAccess)
			.claim("resource_access", resourceAccess)
			.claim("roles", List.of("ignored-top-level-role"))
			.build();

		KeycloakRoleConverter converter = new KeycloakRoleConverter(
				Arrays.asList(" customer-api ", "customer-portal", "customer-api-broken", "customer-api-mixed",
						"customer-api", null, "   "));

		assertEquals(new LinkedHashSet<>(
				List.of("customer-user", "offline_access", "portal-user", "customer-admin")),
			new LinkedHashSet<>(converter.convert(jwt)));
	}

	@Test
	void returnsEmptyCollectionWhenClaimsAreAbsentOrMalformed() {
		KeycloakRoleConverter converter = new KeycloakRoleConverter(List.of("customer-api"));

		assertTrue(converter.convert(jwt().build()).isEmpty());
		assertTrue(converter.convert(jwt().claim("realm_access", "invalid").build()).isEmpty());
		assertTrue(converter.convert(jwt().claim("resource_access", List.of("customer-api")).build()).isEmpty());
		assertTrue(converter.convert(jwt()
			.claim("realm_access", Map.of("roles", "customer-user"))
			.claim("resource_access", Map.of("customer-api", Map.of("roles", List.of())))
			.build()).isEmpty());
	}

	@Test
	void rejectsBlankOrEmptyClientConfiguration() {
		assertThrows(NullPointerException.class, () -> new KeycloakRoleConverter(null));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakRoleConverter(List.of()));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakRoleConverter(Arrays.asList(" ", null)));
	}

	private static Jwt.Builder jwt() {
		return Jwt.withTokenValue("raw-token-value").header("typ", "JWT").subject("alice");
	}
}
