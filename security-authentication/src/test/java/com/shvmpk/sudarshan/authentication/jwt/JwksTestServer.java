package com.shvmpk.sudarshan.authentication.jwt;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * Test-only HTTP server exposing a public JWK Set and OIDC discovery document for
 * issuer-location based decoder tests.
 */
final class JwksTestServer implements AutoCloseable {

	private final HttpServer server;

	private final String issuer;

	private final String jwksUri;

	private final AtomicInteger discoveryRequests = new AtomicInteger();

	private final AtomicInteger jwksRequests = new AtomicInteger();

	JwksTestServer(String realm, JWK... keys) throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		int port = this.server.getAddress().getPort();
		String baseUrl = "http://127.0.0.1:" + port;
		this.issuer = baseUrl + "/realms/" + realm;
		this.jwksUri = this.issuer + "/protocol/openid-connect/certs";

		JWKSet publicJwks = new JWKSet(Arrays.stream(keys).map(JWK::toPublicJWK).toList());
		byte[] jwksBody = publicJwks.toString().getBytes(StandardCharsets.UTF_8);
		this.server.createContext("/realms/" + realm + "/protocol/openid-connect/certs",
				exchange -> respond(exchange, jwksBody, this.jwksRequests));

		String discoveryBody = "{\"issuer\":\"" + this.issuer + "\",\"jwks_uri\":\"" + this.jwksUri + "\"}";
		byte[] discovery = discoveryBody.getBytes(StandardCharsets.UTF_8);
		this.server.createContext("/realms/" + realm + "/.well-known/openid-configuration",
				exchange -> respond(exchange, discovery, this.discoveryRequests));
		this.server.createContext("/realms/" + realm + "/.well-known/oauth-authorization-server",
				exchange -> respond(exchange, discovery, this.discoveryRequests));
		this.server.start();
	}

	String issuer() {
		return this.issuer;
	}

	String jwksUri() {
		return this.jwksUri;
	}

	int discoveryRequests() {
		return this.discoveryRequests.get();
	}

	int jwksRequests() {
		return this.jwksRequests.get();
	}

	@Override
	public void close() {
		this.server.stop(0);
	}

	private static void respond(HttpExchange exchange, byte[] body, AtomicInteger counter) throws IOException {
		try (exchange) {
			counter.incrementAndGet();
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
		}
	}

}
