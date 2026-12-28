package com.shvmpk.sudarshan.policy.opa;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Spring {@link RestClient}-based client for Open Policy Agent (OPA).
 *
 * <p>
 * No OPA Java SDK is used. Enforces strict URL validation, bounded timeouts, safe health
 * checks, and fail-closed strict JSON parsing. Never includes request inputs, response
 * bodies, or credentials in error messages.
 * </p>
 */
public final class OpaPolicyClient {

	/** Default connect timeout for OPA HTTP calls. */
	public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(2);

	/** Default read timeout for OPA HTTP calls. */
	public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(3);

	/** Default OPA decision path. */
	public static final String DEFAULT_DECISION_PATH = "/v1/data/sudarshan/allow";

	private final URI baseUri;

	private final RestClient restClient;

	private final JsonMapper jsonMapper;

	/**
	 * Creates an OPA client with bounded default timeouts.
	 * @param baseUrl absolute http(s) OPA base URL without userinfo, query, or fragment
	 */
	public OpaPolicyClient(String baseUrl) {
		this(baseUrl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT);
	}

	/**
	 * Creates an OPA client with explicit bounded timeouts.
	 * @param baseUrl absolute http(s) OPA base URL
	 * @param connectTimeout positive connect timeout (<= 30s)
	 * @param readTimeout positive read timeout (<= 30s)
	 */
	public OpaPolicyClient(String baseUrl, Duration connectTimeout, Duration readTimeout) {
		this.baseUri = validateBaseUrl(baseUrl);
		Duration connect = validateTimeout(connectTimeout, "connectTimeout");
		Duration read = validateTimeout(readTimeout, "readTimeout");
		HttpClient httpClient = HttpClient.newBuilder().connectTimeout(connect).build();
		JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
		requestFactory.setReadTimeout(read);
		this.restClient = RestClient.builder().baseUrl(this.baseUri.toString()).requestFactory(requestFactory).build();
		this.jsonMapper = JsonMapper.builder().build();
	}

	/**
	 * Checks OPA health using {@code GET /health}.
	 * @return {@code true} only when OPA responds with HTTP 2xx
	 */
	public boolean isHealthy() {
		try {
			return Boolean.TRUE.equals(this.restClient.get()
				.uri("/health")
				.exchange((request, response) -> response.getStatusCode().is2xxSuccessful()));
		}
		catch (RuntimeException failure) {
			return false;
		}
	}

	/**
	 * Evaluates a policy decision at {@code decisionPath}.
	 * @param decisionPath validated path starting with {@code /v1/data/}
	 * @param input safe non-sensitive input payload
	 * @return {@link Optional#of(Object)} with strict boolean decision when OPA returns a
	 * valid boolean {@code result} (or {@code result.allow}); empty when OPA is
	 * unavailable, times out, returns non-2xx, or returns malformed / non-boolean data
	 */
	public Optional<Boolean> evaluateDecision(String decisionPath, Map<String, Object> input) {
		String path = validateDecisionPath(decisionPath);
		Objects.requireNonNull(input, "input must not be null");
		try {
			String body = this.jsonMapper.writeValueAsString(Map.of("input", input));
			String rawResponse = this.restClient.post()
				.uri(path)
				.contentType(MediaType.APPLICATION_JSON)
				.accept(MediaType.APPLICATION_JSON)
				.body(body)
				.retrieve()
				.body(String.class);
			return parseDecision(rawResponse);
		}
		catch (RuntimeException failure) {
			return Optional.empty();
		}
	}

	/**
	 * Parses an OPA response strictly. Only an explicit boolean {@code result} or an
	 * object containing an explicit boolean {@code allow} is accepted.
	 */
	Optional<Boolean> parseDecision(String rawResponse) {
		if (rawResponse == null || rawResponse.isBlank()) {
			return Optional.empty();
		}
		try {
			JsonNode root = this.jsonMapper.readTree(rawResponse);
			if (root == null || !root.isObject() || !root.has("result")) {
				return Optional.empty();
			}
			JsonNode result = root.get("result");
			if (result.isBoolean()) {
				return Optional.of(result.booleanValue());
			}
			if (result.isObject() && result.has("allow") && result.get("allow").isBoolean()) {
				return Optional.of(result.get("allow").booleanValue());
			}
			return Optional.empty();
		}
		catch (RuntimeException failure) {
			return Optional.empty();
		}
	}

	/**
	 * Validates an OPA decision path to prevent path traversal or query injection.
	 * @param decisionPath path starting with {@code /v1/data/}
	 * @return normalized decision path
	 */
	public static String validateDecisionPath(String decisionPath) {
		if (decisionPath == null || decisionPath.isBlank()) {
			throw new IllegalArgumentException("decisionPath must not be blank");
		}
		String trimmed = decisionPath.trim();
		if (!trimmed.startsWith("/v1/data/") || trimmed.length() <= "/v1/data/".length()) {
			throw new IllegalArgumentException("decisionPath must start with /v1/data/ and name a rule");
		}
		if (trimmed.contains("..") || trimmed.contains("//") || trimmed.contains("?") || trimmed.contains("#")) {
			throw new IllegalArgumentException("decisionPath must not contain traversal, query, or fragment");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char ch = trimmed.charAt(i);
			if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
				throw new IllegalArgumentException("decisionPath must not contain whitespace or control chars");
			}
		}
		return trimmed;
	}

	private static URI validateBaseUrl(String baseUrl) {
		if (baseUrl == null || baseUrl.isBlank()) {
			throw new IllegalArgumentException("OPA baseUrl must not be blank");
		}
		URI uri = URI.create(baseUrl.trim());
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null
				|| uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("OPA baseUrl must be an absolute http(s) URL without credentials");
		}
		String raw = uri.toString();
		return raw.endsWith("/") ? URI.create(raw.substring(0, raw.length() - 1)) : uri;
	}

	private static Duration validateTimeout(Duration timeout, String name) {
		Objects.requireNonNull(timeout, name + " must not be null");
		if (timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofSeconds(30)) > 0) {
			throw new IllegalArgumentException(name + " must be between 1ms and 30s");
		}
		return timeout;
	}

}
