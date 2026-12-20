package com.shvmpk.sudarshan.authentication.web;

import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanJwtAuthenticationConverterTest {

	@Test
	void convertsJwtToSudarshanAuthenticationTokenWithEmptyBasicAuthorities() {
		JwtAuthenticationContextFactory factory = new JwtAuthenticationContextFactory(
				List.of(jwt -> List.of("admin")),
				List.of(jwt -> List.of("finance")),
				List.of(jwt -> Map.of("acr", "2")));
		SudarshanJwtAuthenticationConverter converter = new SudarshanJwtAuthenticationConverter(factory);

		Jwt jwt = Jwt.withTokenValue("super-secret-jwt-value")
			.header("typ", "JWT")
			.subject("user-42")
			.issuer("https://keycloak.example.test/realms/demo")
			.claim("azp", "demo-api")
			.build();

		AbstractAuthenticationToken authentication = converter.convert(jwt);
		SudarshanJwtAuthenticationToken token = assertInstanceOf(SudarshanJwtAuthenticationToken.class, authentication);

		assertTrue(token.isAuthenticated());
		assertEquals("user-42", token.getName());
		assertTrue(token.getAuthorities().isEmpty(), "Basic tier must not attach RBAC authorities");
		assertEquals(Set.of("admin"), token.authenticationContext().roles());
		assertEquals(Set.of("finance"), token.authenticationContext().groups());
		assertEquals(Map.of("acr", "2"), token.authenticationContext().attributes());
		assertFalse(token.toString().contains("super-secret-jwt-value"));
		assertFalse(token.toString().contains("user-42"));
	}

}
