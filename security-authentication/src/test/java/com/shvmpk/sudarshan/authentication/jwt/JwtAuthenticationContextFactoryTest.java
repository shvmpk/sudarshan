package com.shvmpk.sudarshan.authentication.jwt;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtAuthenticationContextFactoryTest {

	@Test
	void convertsTrustedClaimsThroughConfiguredConvertersIntoImmutableContext() {
		Jwt jwt = Jwt.withTokenValue("raw-token-value")
			.header("typ", "JWT")
			.subject("alice")
			.issuer("https://keycloak.example.test/realms/customer-realm")
			.claim("azp", "customer-api")
			.claim("client_id", "fallback-client")
			.claim("realm_access", Map.of("roles", List.of("customer-user")))
			.build();

		JwtRoleConverter firstRoles = token -> Arrays.asList(" admin ", "user", "admin", " ", null);
		JwtRoleConverter secondRoles = token -> null;
		JwtGroupConverter firstGroups = token -> List.of(" group-a ", "group-a", "");
		JwtGroupConverter secondGroups = token -> null;
		JwtAttributeConverter firstAttributes = token -> {
			Map<String, Object> attributes = new LinkedHashMap<>();
			attributes.put("acr", "1");
			attributes.put("amr", List.of("pwd", "otp"));
			attributes.put("count", 2);
			attributes.put("enabled", true);
			attributes.put(" ", "ignored");
			attributes.put("secret", null);
			return attributes;
		};
		JwtAttributeConverter secondAttributes = token -> null;

		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(
				List.of(firstRoles, secondRoles), List.of(firstGroups, secondGroups),
				List.of(firstAttributes, secondAttributes));
		AuthenticationContext context = factory.convert(jwt);

		assertEquals("alice", context.subject());
		assertEquals("https://keycloak.example.test/realms/customer-realm", context.issuer().orElseThrow());
		assertEquals("customer-api", context.clientId().orElseThrow());
		assertEquals(java.util.Set.of("admin", "user"), context.roles());
		assertEquals(java.util.Set.of("group-a"), context.groups());
		assertEquals("1", context.attributes().get("acr"));
		assertEquals(List.of("pwd", "otp"), context.attributes().get("amr"));
		assertEquals(2, context.attributes().get("count"));
		assertEquals(true, context.attributes().get("enabled"));
		assertFalse(context.attributes().containsKey(" "));
		assertFalse(context.attributes().containsKey("secret"));
		assertEquals(Map.of("acr", "1", "amr", List.of("pwd", "otp"), "count", 2, "enabled", true),
				context.attributes());
		assertThrows(UnsupportedOperationException.class, () -> context.roles().add("other"));
		assertThrows(UnsupportedOperationException.class, () -> context.groups().add("other"));
		assertThrows(UnsupportedOperationException.class, () -> context.attributes().put("other", "value"));
		assertEquals(0, context.toString().indexOf("alice") == -1 ? 0 : -1);
	}

	@Test
	void fallsBackToClientIdClaimAndAllowsEmptyConvertersAndMissingOptionalClaims() {
		Jwt jwt = Jwt.withTokenValue("raw-token-value")
			.header("typ", "JWT")
			.subject("alice")
			.claim("client_id", " customer-api ")
			.build();
		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(null, null, null);

		AuthenticationContext context = factory.convert(jwt);

		assertEquals("alice", context.subject());
		assertTrue(context.issuer().isEmpty());
		assertEquals("customer-api", context.clientId().orElseThrow());
		assertTrue(context.roles().isEmpty());
		assertTrue(context.groups().isEmpty());
		assertTrue(context.attributes().isEmpty());
	}

	@Test
	void rejectsMissingOrBlankSubjectAndNullToken() {
		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(List.of(), List.of(),
				List.of());
		Jwt blankSubject = Jwt.withTokenValue("raw-token-value").header("typ", "JWT").subject(" ").build();
		Jwt missingSubject = Jwt.withTokenValue("raw-token-value").header("typ", "JWT").claim("scope", "read").build();

		assertThrows(BadJwtException.class, () -> factory.convert(blankSubject));
		assertThrows(BadJwtException.class, () -> factory.convert(missingSubject));
		assertThrows(NullPointerException.class, () -> factory.convert(null));
	}

	@Test
	void converterFailuresAreSanitizedAndNeverLeakClaimValues() {
		Jwt jwt = Jwt.withTokenValue("raw-token-value").header("typ", "JWT").subject("alice").build();
		JwtRoleConverter failing = token -> {
			throw new IllegalStateException("super-secret-claim-value");
		};
		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(List.of(failing), List.of(),
				List.of());

		BadJwtException ex = assertThrows(BadJwtException.class, () -> factory.convert(jwt));
		assertEquals("Invalid token", ex.getMessage());
		assertFalse(ex.getMessage().contains("super-secret-claim-value"));
	}

	@Test
	void rejectsNullConverterElements() {
		JwtRoleConverter role = token -> List.of();
		JwtGroupConverter group = token -> List.of();
		JwtAttributeConverter attribute = token -> Map.of();
		assertThrows(NullPointerException.class, () -> new JwtAuthenticationContextFactory(Arrays.asList(role, null),
				List.of(group), List.of(attribute)));
		assertThrows(NullPointerException.class, () -> new JwtAuthenticationContextFactory(List.of(role),
				Arrays.asList(group, null), List.of(attribute)));
		assertThrows(NullPointerException.class, () -> new JwtAuthenticationContextFactory(List.of(role),
				List.of(group), Arrays.asList(attribute, null)));
	}
}
