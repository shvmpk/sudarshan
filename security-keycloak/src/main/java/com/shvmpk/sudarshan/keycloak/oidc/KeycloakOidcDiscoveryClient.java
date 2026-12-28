package com.shvmpk.sudarshan.keycloak.oidc;

import java.net.URI;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.authentication.oauth2.OidcDiscoveryMetadata;
import com.shvmpk.sudarshan.authentication.oauth2.RestClientOAuth2TokenClient;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Discovers and validates Keycloak OpenID Connect realm metadata via Spring
 * {@link RestClient}.
 *
 * <p>
 * Performs strict issuer equality verification so discovery responses cannot redirect
 * token or JWK exchanges to an untrusted issuer.
 * </p>
 */
public class KeycloakOidcDiscoveryClient {

	private static final String DISCOVERY_SUFFIX = "/.well-known/openid-configuration";

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final RestClient restClient;

	public KeycloakOidcDiscoveryClient() {
		this(RestClientOAuth2TokenClient.defaultRestClient());
	}

	public KeycloakOidcDiscoveryClient(RestClient restClient) {
		this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
	}

	/**
	 * Fetches and validates OIDC discovery metadata for a realm issuer URI.
	 * @param expectedIssuer expected Keycloak realm issuer URI
	 * @return validated discovery metadata
	 */
	public OidcDiscoveryMetadata discover(String expectedIssuer) {
		String normalizedIssuer = normalizeIssuer(expectedIssuer);
		URI discoveryUri = URI.create(normalizedIssuer + DISCOVERY_SUFFIX);
		String body;
		try {
			body = this.restClient.get()
				.uri(discoveryUri)
				.accept(MediaType.APPLICATION_JSON)
				.retrieve()
				.body(String.class);
		}
		catch (RestClientException ex) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
		if (body == null || body.isBlank()) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
		return parseAndValidate(body, normalizedIssuer);
	}

	private static OidcDiscoveryMetadata parseAndValidate(String body, String expectedIssuer) {
		try {
			JsonNode json = JSON.readTree(body);
			if (json == null || !json.isObject()) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			String discoveredIssuer = textOrNull(json, "issuer");
			if (!expectedIssuer.equals(discoveredIssuer)) {
				throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
			}
			URI authorizationEndpoint = requiredHttpUri(json, "authorization_endpoint");
			URI tokenEndpoint = requiredHttpUri(json, "token_endpoint");
			URI jwksUri = requiredHttpUri(json, "jwks_uri");
			Optional<URI> revocationEndpoint = optionalHttpUri(json, "revocation_endpoint");
			Optional<URI> endSessionEndpoint = optionalHttpUri(json, "end_session_endpoint");
			return new OidcDiscoveryMetadata(discoveredIssuer, authorizationEndpoint, tokenEndpoint, jwksUri,
					revocationEndpoint, endSessionEndpoint);
		}
		catch (JacksonException | IllegalArgumentException ex) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
	}

	private static String normalizeIssuer(String issuer) {
		if (issuer == null || issuer.isBlank()) {
			throw new IllegalArgumentException("issuer must not be blank");
		}
		String trimmed = issuer.trim();
		while (trimmed.endsWith("/")) {
			trimmed = trimmed.substring(0, trimmed.length() - 1);
		}
		URI uri = URI.create(trimmed);
		validateHttpUri(uri);
		return trimmed;
	}

	private static URI requiredHttpUri(JsonNode json, String field) {
		String raw = textOrNull(json, field);
		if (raw == null) {
			throw new IllegalArgumentException("Missing required discovery field: " + field);
		}
		URI uri = URI.create(raw);
		validateHttpUri(uri);
		return uri;
	}

	private static Optional<URI> optionalHttpUri(JsonNode json, String field) {
		String raw = textOrNull(json, field);
		if (raw == null) {
			return Optional.empty();
		}
		URI uri = URI.create(raw);
		validateHttpUri(uri);
		return Optional.of(uri);
	}

	private static void validateHttpUri(URI uri) {
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null
				|| uri.getRawFragment() != null) {
			throw new IllegalArgumentException("Discovery endpoint must be an absolute http(s) URI");
		}
	}

	private static String textOrNull(JsonNode json, String field) {
		JsonNode node = json.get(field);
		if (node == null || node.isNull()) {
			return null;
		}
		String value = node.asString();
		return (value == null || value.isBlank()) ? null : value.trim();
	}

}
