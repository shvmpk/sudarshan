package com.shvmpk.sudarshan.exceptions;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ApiErrorResponseTest {

	@Test
	void serializesExactStandardErrorContract() throws Exception {
		Instant timestamp = Instant.parse("2026-12-18T10:00:00Z");
		ApiErrorResponse response = new ApiErrorResponse(timestamp, 403, "FORBIDDEN", "Insufficient permissions.",
				"/api/reports", "request-id");

		JsonNode json = ErrorContractTestSupport.JSON_MAPPER.readTree(
				ErrorContractTestSupport.JSON_MAPPER.writeValueAsString(response));

		assertEquals(Instant.parse("2026-12-18T10:00:00Z"), Instant.parse(json.get("timestamp").asString()));
		assertEquals(403, json.get("status").asInt());
		assertEquals("FORBIDDEN", json.get("error").asString());
		assertEquals("Insufficient permissions.", json.get("message").asString());
		assertEquals("/api/reports", json.get("path").asString());
		assertEquals("request-id", json.get("correlationId").asString());
		assertEquals(6, json.size());
	}

	@Test
	void rejectsInvalidRequiredFields() {
		Instant timestamp = Instant.parse("2026-12-18T10:00:00Z");
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(null, 403, "FORBIDDEN",
				"Insufficient permissions.", "/api", "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 399, "FORBIDDEN",
				"Insufficient permissions.", "/api", "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 600, "FORBIDDEN",
				"Insufficient permissions.", "/api", "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 403, " ",
				"Insufficient permissions.", "/api", "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 403, "FORBIDDEN", " ",
				"/api", "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 403, "FORBIDDEN",
				"Insufficient permissions.", null, "id"));
		assertThrows(IllegalArgumentException.class, () -> new ApiErrorResponse(timestamp, 403, "FORBIDDEN",
				"Insufficient permissions.", "/api", " "));
	}

}
