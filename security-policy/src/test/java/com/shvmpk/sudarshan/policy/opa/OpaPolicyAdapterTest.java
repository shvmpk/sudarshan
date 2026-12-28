package com.shvmpk.sudarshan.policy.opa;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OpaPolicyAdapterTest {

	private HttpServer server;

	private String baseUrl;

	private final AtomicInteger statusCode = new AtomicInteger(200);

	private final AtomicReference<String> responseBody = new AtomicReference<>("{\"result\":false}");

	private final AtomicReference<String> capturedRequestBody = new AtomicReference<>("");

	@BeforeEach
	void startServer() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.createContext("/health", exchange -> {
			byte[] bytes = "{}".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(this.statusCode.get(), bytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		});
		this.server.createContext("/v1/data/", exchange -> {
			byte[] reqBytes = exchange.getRequestBody().readAllBytes();
			this.capturedRequestBody.set(new String(reqBytes, StandardCharsets.UTF_8));
			byte[] respBytes = this.responseBody.get().getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(this.statusCode.get(), respBytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(respBytes);
			}
		});
		this.server.start();
		this.baseUrl = "http://127.0.0.1:" + this.server.getAddress().getPort();
	}

	@AfterEach
	void stopServer() {
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void evaluatesBooleanAndStructuredAllowResultsAndSanitizesInput() {
		OpaPolicyEngine engine = new OpaPolicyEngine(new OpaPolicyClient(this.baseUrl), "/v1/data/app/authz/allow");
		AuthorizationRequest request = AuthorizationRequest
			.builder(AuthenticationContext.builder("user-1")
				.roles(List.of("ANALYST"))
				.attributes(Map.of("department", "finance", "accessToken", "raw-secret-token"))
				.build(), Resource.of("report", "r-1"), Action.of("READ"))
			.requiredPermissions(List.of(Permission.of("REPORT_VIEW")))
			.attributes(Map.of("clientSecret", "super-secret", "region", "eu"))
			.build();

		this.responseBody.set("{\"result\":true}");
		AuthorizationDecision allowed = engine.evaluate(request);
		assertTrue(allowed.isAllowed());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), allowed.reasonCodes());
		String sent = this.capturedRequestBody.get();
		assertTrue(sent.contains("\"department\":\"finance\""));
		assertTrue(sent.contains("\"region\":\"eu\""));
		assertFalse(sent.contains("raw-secret-token"));
		assertFalse(sent.contains("super-secret"));

		this.responseBody.set("{\"result\":{\"allow\":true}}");
		assertTrue(engine.evaluate(request).isAllowed());

		this.responseBody.set("{\"result\":false}");
		AuthorizationDecision denied = engine.evaluate(request);
		assertTrue(denied.isDenied());
		assertEquals(List.of(PolicyReasonCodes.POLICY_DENIED), denied.reasonCodes());
	}

	@Test
	void failsClosedOnMissingMalformedNonBooleanOrErrorResponsesAndOutage() {
		OpaPolicyClient client = new OpaPolicyClient(this.baseUrl);
		OpaPolicyEngine engine = new OpaPolicyEngine(client);
		AuthorizationRequest request = AuthorizationRequest
			.builder(AuthenticationContext.of("user-1"), Resource.of("report"), Action.of("READ"))
			.build();

		assertTrue(client.isHealthy());

		for (String badBody : List.of("", "{}", "{\"result\":\"true\"}", "{\"result\":1}", "{\"result\":{}}",
				"not-json")) {
			this.responseBody.set(badBody);
			AuthorizationDecision decision = engine.evaluate(request);
			assertTrue(decision.isDenied());
			assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), decision.reasonCodes());
		}

		this.statusCode.set(503);
		assertFalse(client.isHealthy());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), engine.evaluate(request).reasonCodes());

		this.server.stop(0);
		assertFalse(client.isHealthy());
		assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), engine.evaluate(request).reasonCodes());
	}

	@Test
	void validatesBaseUrlAndDecisionPathStrictly() {
		assertThrows(IllegalArgumentException.class, () -> new OpaPolicyClient("https://user:pass@opa.local"));
		assertThrows(IllegalArgumentException.class, () -> new OpaPolicyClient("ftp://opa.local"));
		assertThrows(IllegalArgumentException.class, () -> new OpaPolicyClient("https://opa.local?x=1"));
		assertThrows(IllegalArgumentException.class, () -> OpaPolicyClient.validateDecisionPath("/v1/policies/x"));
		assertThrows(IllegalArgumentException.class, () -> OpaPolicyClient.validateDecisionPath("/v1/data/../x"));
		assertThrows(IllegalArgumentException.class, () -> OpaPolicyClient.validateDecisionPath("/v1/data/a?b=1"));
	}

}
