package com.shvmpk.sudarshan.keycloak.authorization;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Client for Keycloak Authorization Services using the standard OAuth 2.0 UMA Ticket
 * grant ({@code response_mode=decision}).
 *
 * <p>
 * Never logs bearer tokens or response bodies and uses no deprecated Keycloak adapters.
 * </p>
 */
public final class KeycloakAuthorizationServicesClient {

	/** Standard UMA grant type supported by Keycloak Authorization Services. */
	public static final String UMA_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:uma-ticket";

	private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(3);

	private final String tokenEndpointPath;

	private final String audienceClientId;

	private final RestClient restClient;

	private final JsonMapper jsonMapper;

	public KeycloakAuthorizationServicesClient(String serverUrl, String realm, String audienceClientId) {
		this(serverUrl, realm, audienceClientId, DEFAULT_TIMEOUT, DEFAULT_TIMEOUT);
	}

	public KeycloakAuthorizationServicesClient(String serverUrl, String realm, String audienceClientId,
			Duration connectTimeout, Duration readTimeout) {
		URI base = validateServerUrl(serverUrl);
		if (realm == null || realm.isBlank()) {
			throw new IllegalArgumentException("realm must not be blank");
		}
		if (audienceClientId == null || audienceClientId.isBlank()) {
			throw new IllegalArgumentException("audienceClientId must not be blank");
		}
		Objects.requireNonNull(connectTimeout, "connectTimeout must not be null");
		Objects.requireNonNull(readTimeout, "readTimeout must not be null");
		this.tokenEndpointPath = "/realms/" + realm.trim() + "/protocol/openid-connect/token";
		this.audienceClientId = audienceClientId.trim();
		HttpClient httpClient = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
		JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
		requestFactory.setReadTimeout(readTimeout);
		this.restClient = RestClient.builder().baseUrl(base.toString()).requestFactory(requestFactory).build();
		this.jsonMapper = JsonMapper.builder().build();
	}

	/**
	 * Requests a boolean authorization decision from Keycloak.
	 * @param bearerToken validated caller access token
	 * @param permission UMA permission string ({@code resource#scope})
	 * @return {@code true}/{@code false} on explicit decision; empty on outage, timeout,
	 * authentication error, or malformed response
	 */
	public Optional<Boolean> evaluateDecision(String bearerToken, String permission) {
		if (bearerToken == null || bearerToken.isBlank() || permission == null || permission.isBlank()) {
			return Optional.empty();
		}
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", UMA_GRANT_TYPE);
		form.add("audience", this.audienceClientId);
		form.add("permission", permission);
		form.add("response_mode", "decision");
		try {
			return this.restClient.post()
				.uri(this.tokenEndpointPath)
				.contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.accept(MediaType.APPLICATION_JSON)
				.headers(headers -> headers.setBearerAuth(bearerToken))
				.body(form)
				.exchange((request, response) -> {
					int status = response.getStatusCode().value();
					if (status == 403) {
						return Optional.of(false);
					}
					if (status < 200 || status >= 300) {
						return Optional.empty();
					}
					String body = response.bodyTo(String.class);
					return parseResult(body);
				});
		}
		catch (RuntimeException failure) {
			return Optional.empty();
		}
	}

	private Optional<Boolean> parseResult(String body) {
		if (body == null || body.isBlank()) {
			return Optional.empty();
		}
		try {
			JsonNode root = this.jsonMapper.readTree(body);
			if (root != null && root.isObject() && root.has("result") && root.get("result").isBoolean()) {
				return Optional.of(root.get("result").booleanValue());
			}
			return Optional.empty();
		}
		catch (RuntimeException failure) {
			return Optional.empty();
		}
	}

	private static URI validateServerUrl(String serverUrl) {
		if (serverUrl == null || serverUrl.isBlank()) {
			throw new IllegalArgumentException("serverUrl must not be blank");
		}
		URI uri = URI.create(serverUrl.trim());
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null
				|| uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("serverUrl must be an absolute http(s) URL without credentials");
		}
		String raw = uri.toString();
		return raw.endsWith("/") ? URI.create(raw.substring(0, raw.length() - 1)) : uri;
	}

}
