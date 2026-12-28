package com.shvmpk.sudarshan.autoconfigure.authorization;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeycloakRoleGrantExtractorTest {

	@Test
	void restoresRealmAndClientProvenanceOnlyForAcceptedRoles() {
		KeycloakRoleGrantExtractor extractor = new KeycloakRoleGrantExtractor(
				Arrays.asList(" customer-api ", " ", null, "billing-api"));
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.role("ADMIN")
			.role("AUDITOR")
			.role("WRITER")
			.role("SHARED")
			.build();
		Jwt jwt = Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.subject("alice")
			.claim("realm_access", Map.of("roles", List.of("ADMIN", "SHARED", "unaccepted-realm-role")))
			.claim("resource_access",
					Map.of("customer-api", Map.of("roles", List.of("AUDITOR", "SHARED")), "billing-api",
							Map.of("roles", List.of("SHARED")), "unconfigured-client",
							Map.of("roles", List.of("WRITER", "unaccepted-client-role"))))
			.build();

		Set<RoleGrant> grants = extractor.resolve(principal, jwt);

		assertEquals(Set.of(RoleGrant.realm("ADMIN"), RoleGrant.realm("SHARED"),
				RoleGrant.client("customer-api", "AUDITOR"), RoleGrant.client("customer-api", "SHARED"),
				RoleGrant.client("billing-api", "SHARED"), RoleGrant.configured("WRITER")), grants);
		assertTrue(grants.contains(RoleGrant.realm("SHARED")));
		assertTrue(grants.contains(RoleGrant.client("customer-api", "SHARED")));
		assertThrows(UnsupportedOperationException.class, () -> grants.add(RoleGrant.realm("OTHER")));
	}

	@Test
	void mapsUnmatchedFlatRolesToConfiguredRolesWithoutClientProvenance() {
		KeycloakRoleGrantExtractor extractor = new KeycloakRoleGrantExtractor(List.of("customer-api"));
		AuthenticationContext principal = AuthenticationContext.builder("service-1")
			.role("FLAT_ROLE")
			.role("AUDITOR")
			.build();
		Jwt jwt = Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.subject("service-1")
			.claim("resource_access",
					Map.of("unconfigured-client", Map.of("roles", List.of("AUDITOR")), "customer-api",
							Map.of("roles", List.of("ignored-accepted-role"))))
			.build();

		Set<RoleGrant> grants = extractor.resolve(principal, jwt);

		assertEquals(Set.of(RoleGrant.configured("FLAT_ROLE"), RoleGrant.configured("AUDITOR")), grants);
		assertTrue(grants.stream().noneMatch(grant -> grant.role().scope().name().equals("CLIENT")));
	}

	@Test
	void ignoresMalformedClaimsSafely() {
		KeycloakRoleGrantExtractor extractor = new KeycloakRoleGrantExtractor(List.of("customer-api"));
		AuthenticationContext principal = AuthenticationContext.builder("alice").role("ACCEPTED").build();

		Set<RoleGrant> malformedShapes = extractor.resolve(principal,
				Jwt.withTokenValue("token-1")
					.header("alg", "RS256")
					.subject("alice")
					.claim("realm_access", "not-a-map")
					.claim("resource_access", List.of("not-a-map"))
					.build());
		assertEquals(Set.of(RoleGrant.configured("ACCEPTED")), malformedShapes);

		Set<RoleGrant> malformedEntries = extractor.resolve(principal,
				Jwt.withTokenValue("token-2")
					.header("alg", "RS256")
					.subject("alice")
					.claim("realm_access",
							Map.of("roles", Arrays.asList("ACCEPTED", null, " ", 42, Map.of("role", "ACCEPTED"))))
					.claim("resource_access",
							Map.of("customer-api", Map.of("roles", "not-a-collection"), "another-client", "not-a-map"))
					.build());
		assertEquals(Set.of(RoleGrant.realm("ACCEPTED")), malformedEntries);

		Set<RoleGrant> trimmedClaims = extractor.resolve(AuthenticationContext.builder("alice").role("ADMIN").build(),
				Jwt.withTokenValue("token-3")
					.header("alg", "RS256")
					.subject("alice")
					.claim("realm_access", Map.of("roles", List.of(" ADMIN ")))
					.claim("resource_access", Map.of("customer-api", Map.of("roles", List.of("  "))))
					.build());
		assertEquals(Set.of(RoleGrant.realm("ADMIN")), trimmedClaims);
	}

	@Test
	void validatesConstructorAndResolveInputs() {
		assertThrows(NullPointerException.class, () -> new KeycloakRoleGrantExtractor(null));
		assertThrows(SudarshanConfigurationException.class, () -> new KeycloakRoleGrantExtractor(List.of()));
		assertThrows(SudarshanConfigurationException.class,
				() -> new KeycloakRoleGrantExtractor(Arrays.asList(" ", null)));

		KeycloakRoleGrantExtractor extractor = new KeycloakRoleGrantExtractor(List.of("customer-api"));
		Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("alice").build();
		assertThrows(NullPointerException.class, () -> extractor.resolve(null, jwt));
		assertThrows(NullPointerException.class, () -> extractor.resolve(AuthenticationContext.of("alice"), null));
	}

}
