package com.shvmpk.sudarshan.authentication.web;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanCorsConfigurationFactoryTest {

	@Test
	void emptyOriginsDenyAllCrossOriginRequests() {
		CorsConfigurationSource source = SudarshanCorsConfigurationFactory.create(List.of(), true);
		CorsConfiguration config = source.getCorsConfiguration(new MockHttpServletRequest("GET", "/api/items"));
		assertNotNull(config);
		assertTrue(config.getAllowedOrigins() == null || config.getAllowedOrigins().isEmpty());
		assertNull(config.getAllowedOriginPatterns());
		assertFalse(Boolean.TRUE.equals(config.getAllowCredentials()));
		assertNull(config.checkOrigin("https://evil.example.test"));
	}

	@Test
	void explicitOriginsAllowOnlyConfiguredOrigins() {
		CorsConfigurationSource source = SudarshanCorsConfigurationFactory
			.create(List.of("https://app.example.test", "https://admin.example.test:8443"), true);
		CorsConfiguration config = source.getCorsConfiguration(new MockHttpServletRequest("GET", "/api/items"));
		assertNotNull(config);
		assertEquals("https://app.example.test", config.checkOrigin("https://app.example.test"));
		assertNull(config.checkOrigin("https://evil.example.test"));
		assertTrue(Boolean.TRUE.equals(config.getAllowCredentials()));
		assertTrue(config.getAllowedHeaders().contains("Authorization"));
		assertTrue(config.getAllowedHeaders().contains("X-Correlation-ID"));
		assertTrue(config.getExposedHeaders().contains("X-Correlation-ID"));
	}

	@Test
	void rejectsWildcardsAndMalformedOrigins() {
		for (String invalid : new String[] { "*", "https://*.example.test", "https://app.example.test/path",
				"ftp://app.example.test", "https://user:pass@app.example.test", "https://app.example.test?a=1",
				"https://app.example.test#frag", " " }) {
			assertThrows(IllegalArgumentException.class,
					() -> SudarshanCorsConfigurationFactory.create(List.of(invalid), false),
					() -> "expected rejection for origin: " + invalid);
		}
	}

}
