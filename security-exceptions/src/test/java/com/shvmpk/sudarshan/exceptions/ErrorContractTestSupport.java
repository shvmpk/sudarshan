package com.shvmpk.sudarshan.exceptions;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class ErrorContractTestSupport {

	static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private static final Set<String> EXPECTED_FIELDS = Set.of("timestamp", "status", "error", "message", "path",
			"correlationId");

	private ErrorContractTestSupport() {
	}

	static JsonNode assertErrorContract(MockHttpServletResponse response, int expectedStatus,
			SecurityErrorCode expectedCode, String expectedPath, String expectedCorrelationId,
			String... forbiddenFragments) throws Exception {
		assertEquals(expectedStatus, response.getStatus());
		assertNotNull(response.getContentType(), "error response must set a content type");
		assertTrue(MediaType.parseMediaType(response.getContentType()).isCompatibleWith(MediaType.APPLICATION_JSON),
				() -> "unexpected content type: " + response.getContentType());
		assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL));

		String body = response.getContentAsString(StandardCharsets.UTF_8);
		JsonNode json = JSON_MAPPER.readTree(body);
		assertNotNull(json);
		assertEquals(EXPECTED_FIELDS, new HashSet<>(json.propertyNames()));
		assertEquals(expectedStatus, json.get("status").asInt());
		assertEquals(expectedCode.code(), json.get("error").asString());
		assertEquals(expectedCode.defaultMessage(), json.get("message").asString());
		assertEquals(expectedPath, json.get("path").asString());

		Instant timestamp = Instant.parse(json.get("timestamp").asString());
		Duration age = Duration.between(timestamp, Instant.now()).abs();
		assertTrue(age.compareTo(Duration.ofMinutes(1)) < 0,
				() -> "error timestamp is not near current UTC time: " + timestamp);

		String correlationId = json.get("correlationId").asString();
		assertNotNull(correlationId);
		new CorrelationId(correlationId);
		assertEquals(correlationId, response.getHeader(CorrelationIdContext.HEADER_NAME));
		if (expectedCorrelationId != null) {
			assertEquals(expectedCorrelationId, correlationId);
		}

		for (String forbidden : forbiddenFragments) {
			assertFalse(body.contains(forbidden),
					() -> "error response leaked forbidden fragment '" + forbidden + "': " + body);
		}
		assertFalse(body.contains("stackTrace"), () -> "error response leaked stack trace metadata: " + body);
		assertFalse(body.contains("java.lang."), () -> "error response leaked Java class details: " + body);
		assertFalse(body.contains("org.springframework"), () -> "error response leaked framework details: " + body);
		return json;
	}

}
