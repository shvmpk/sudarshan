package com.shvmpk.sudarshan.keycloak.identity;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.springframework.web.util.UriUtils;

/**
 * Embedded HTTP stub emulating Keycloak's token and Admin REST endpoints for
 * unit tests.
 */
final class KeycloakAdminStubServer implements AutoCloseable {

	static final String REALM = "demo-realm";

	static final String CLIENT_ID = "admin-client";

	static final String CLIENT_SECRET = "admin-secret";

	private final HttpServer server;

	private final List<Req> tokenRequests = Collections.synchronizedList(new ArrayList<>());

	private final List<Req> adminRequests = Collections.synchronizedList(new ArrayList<>());

	private final AtomicReference<AdminHandler> handler = new AtomicReference<>((request) -> Stub.empty(404));

	private volatile int tokenFailureStatus;

	private volatile String tokenFailureBody;

	private volatile int tokenExpiresIn = 300;

	KeycloakAdminStubServer() {
		try {
			this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		}
		catch (IOException ex) {
			throw new IllegalStateException(ex);
		}
		this.server.createContext("/", this::handle);
		this.server.start();
	}

	void setHandler(AdminHandler handler) {
		this.handler.set(handler);
	}

	void setTokenFailure(int status, String body) {
		this.tokenFailureStatus = status;
		this.tokenFailureBody = body;
	}

	void setTokenExpiresIn(int expiresIn) {
		this.tokenExpiresIn = expiresIn;
	}

	String serverUrl() {
		return "http://127.0.0.1:" + this.server.getAddress().getPort();
	}

	String adminBaseUrl() {
		return serverUrl() + "/admin";
	}

	List<Req> tokenRequests() {
		return List.copyOf(this.tokenRequests);
	}

	List<Req> adminRequests() {
		return List.copyOf(this.adminRequests);
	}

	KeycloakIdentityManagementClient newClient() {
		return new KeycloakIdentityManagementClient(adminBaseUrl(), serverUrl(), REALM, CLIENT_ID, CLIENT_SECRET);
	}

	@Override
	public void close() {
		this.server.stop(0);
	}

	private void handle(HttpExchange exchange) throws IOException {
		String method = exchange.getRequestMethod();
		String rawPath = exchange.getRequestURI().getRawPath();
		String rawQuery = exchange.getRequestURI().getRawQuery();
		String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
		String authorization = exchange.getRequestHeaders().getFirst("Authorization");
		String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
		Req request = new Req(method, rawPath, rawQuery, body, authorization, contentType);
		Stub response;
		try {
			if (rawPath.endsWith("/protocol/openid-connect/token")) {
				this.tokenRequests.add(request);
				if (this.tokenFailureStatus != 0) {
					response = Stub.json(this.tokenFailureStatus, this.tokenFailureBody);
				}
				else {
					String token = "admin-token-" + this.tokenRequests.size();
					response = Stub.json(200, "{\"access_token\":\"" + token
							+ "\",\"token_type\":\"Bearer\",\"expires_in\":" + this.tokenExpiresIn + "}");
				}
			}
			else {
				this.adminRequests.add(request);
				response = this.handler.get().handle(request);
			}
		}
		catch (Exception ex) {
			response = Stub.json(500, "stub-failure: " + ex);
		}
		byte[] bytes = (response.body() == null) ? new byte[0] : response.body().getBytes(StandardCharsets.UTF_8);
		if (bytes.length > 0) {
			exchange.getResponseHeaders().add("Content-Type", "application/json");
		}
		for (Map.Entry<String, String> header : response.headers().entrySet()) {
			exchange.getResponseHeaders().add(header.getKey(), header.getValue());
		}
		exchange.sendResponseHeaders(response.status(), bytes.length == 0 ? -1 : bytes.length);
		if (bytes.length > 0) {
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		}
		else {
			exchange.close();
		}
	}

	@FunctionalInterface
	interface AdminHandler {

		Stub handle(Req request) throws Exception;

	}

	record Stub(int status, String body, Map<String, String> headers) {

		static Stub json(int status, String body) {
			return new Stub(status, body, Map.of());
		}

		static Stub empty(int status) {
			return new Stub(status, null, Map.of());
		}

		static Stub created(String location) {
			return new Stub(201, null, Map.of("Location", location));
		}

		static Stub redirect(String location) {
			return new Stub(302, null, Map.of("Location", location));
		}

	}

	record Req(String method, String rawPath, String rawQuery, String body, String authorization,
			String contentType) {

		String decodedPath() {
			return UriUtils.decode(this.rawPath, StandardCharsets.UTF_8);
		}

		String queryParam(String name) {
			if (this.rawQuery == null || this.rawQuery.isEmpty()) {
				return null;
			}
			for (String pair : this.rawQuery.split("&")) {
				int separator = pair.indexOf('=');
				String key = (separator >= 0) ? pair.substring(0, separator) : pair;
				String value = (separator >= 0) ? pair.substring(separator + 1) : "";
				if (name.equals(URLDecoder.decode(key, StandardCharsets.UTF_8))) {
					return URLDecoder.decode(value, StandardCharsets.UTF_8);
				}
			}
			return null;
		}

	}

}
