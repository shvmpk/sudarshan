package com.shvmpk.sudarshan.keycloak.identity;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientAuthenticationMethod;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2ClientRegistration;
import com.shvmpk.sudarshan.authentication.oauth2.OAuth2TokenResponse;
import com.shvmpk.sudarshan.authentication.oauth2.RestClientOAuth2TokenClient;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriUtils;

/**
 * Internal HTTP transport for Keycloak Admin REST calls.
 *
 * <p>
 * Acquires and caches a short-lived service-account token using Client Credentials
 * against the configured realm, retries once on a 401 response, encodes all path and
 * query values, and maps provider failures to safe {@link SudarshanException} codes
 * without exposing credentials, tokens, or provider error bodies.
 * </p>
 */
public final class KeycloakAdminTransport {

	private static final long TOKEN_REFRESH_SKEW_SECONDS = 30L;

	private static final MediaType JSON = MediaType.APPLICATION_JSON;

	private final URI adminBaseUri;

	private final String realm;

	private final RestClient restClient;

	private final RestClientOAuth2TokenClient tokenClient;

	private final OAuth2ClientRegistration tokenRegistration;

	private final Object tokenLock = new Object();

	private volatile CachedToken cachedToken;

	KeycloakAdminTransport(String adminBaseUrl, String serverUrl, String realm, String clientId, String clientSecret) {
		this(adminBaseUrl, serverUrl, realm, clientId, clientSecret, RestClientOAuth2TokenClient.defaultRestClient());
	}

	KeycloakAdminTransport(String adminBaseUrl, String serverUrl, String realm, String clientId, String clientSecret,
			RestClient restClient) {
		this.adminBaseUri = URI.create(normalizeBaseUrl(requireHttpUri(adminBaseUrl, "adminBaseUrl")));
		this.realm = requireText(realm, "realm", 255);
		this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
		URI normalizedServerUri = URI.create(normalizeBaseUrl(requireHttpUri(serverUrl, "serverUrl")));
		String normalizedClientId = requireText(clientId, "clientId", 255);
		if (clientSecret == null || clientSecret.isBlank()) {
			throw new IllegalArgumentException("clientSecret must not be blank");
		}
		if (containsControlCharacter(clientSecret)) {
			throw new IllegalArgumentException("clientSecret must not contain control characters");
		}
		URI tokenEndpoint = URI.create(normalizedServerUri + "/realms/"
				+ UriUtils.encodePathSegment(this.realm, StandardCharsets.UTF_8) + "/protocol/openid-connect/token");
		this.tokenRegistration = new OAuth2ClientRegistration("keycloak-admin", tokenEndpoint, tokenEndpoint,
				tokenEndpoint, null, null, normalizedClientId, clientSecret,
				OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of());
		this.tokenClient = new RestClientOAuth2TokenClient(this.restClient);
	}

	/**
	 * Executes a POST with no body against encoded path segments under the configured
	 * realm (used for session termination endpoints).
	 * @param pathSegments path segments beneath {@code /realms/{realm}}
	 */
	public void postNoContent(List<String> pathSegments) {
		Objects.requireNonNull(pathSegments, "pathSegments must not be null");
		execute(HttpMethod.POST, pathSegments, Map.of(), null, false);
	}

	TransportResponse execute(HttpMethod method, List<String> pathSegments, Map<String, String> queryParameters,
			String jsonBody, boolean notFoundAsEmpty) {
		Objects.requireNonNull(method, "method must not be null");
		URI uri = buildUri(pathSegments, queryParameters);
		for (int attempt = 0; attempt < 2; attempt++) {
			String token = accessToken(attempt > 0);
			try {
				RestClient.RequestBodySpec request = this.restClient.method(method)
					.uri(uri)
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
					.accept(JSON);
				if (jsonBody != null) {
					request.contentType(JSON);
				}
				ResponseEntity<String> response = ((jsonBody == null) ? request : request.body(jsonBody)).retrieve()
					.toEntity(String.class);
				if (!response.getStatusCode().is2xxSuccessful()) {
					throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
				}
				return new TransportResponse(response.getStatusCode().value(), response.getHeaders(),
						response.getBody());
			}
			catch (RestClientResponseException ex) {
				int status = ex.getStatusCode().value();
				if (status == 401 && attempt == 0) {
					invalidateToken(token);
					continue;
				}
				if (status == 404 && notFoundAsEmpty) {
					return null;
				}
				throw mapStatus(status);
			}
			catch (RestClientException ex) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
		}
		throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
	}

	private URI buildUri(List<String> pathSegments, Map<String, String> queryParameters) {
		StringBuilder uri = new StringBuilder(this.adminBaseUri.toString());
		uri.append("/realms/").append(encodePath(this.realm));
		for (String segment : pathSegments) {
			uri.append('/').append(encodePath(segment));
		}
		if (queryParameters != null && !queryParameters.isEmpty()) {
			char separator = '?';
			for (Map.Entry<String, String> entry : queryParameters.entrySet()) {
				uri.append(separator)
					.append(encodeQuery(entry.getKey()))
					.append('=')
					.append(encodeQuery(entry.getValue()));
				separator = '&';
			}
		}
		return URI.create(uri.toString());
	}

	private static String encodePath(String value) {
		return UriUtils.encodePathSegment(value, StandardCharsets.UTF_8);
	}

	private static String encodeQuery(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

	private String accessToken(boolean forceRefresh) {
		CachedToken cached = this.cachedToken;
		if (!forceRefresh && cached != null && Instant.now().isBefore(cached.refreshAt())) {
			return cached.token();
		}
		synchronized (this.tokenLock) {
			cached = this.cachedToken;
			if (!forceRefresh && cached != null && Instant.now().isBefore(cached.refreshAt())) {
				return cached.token();
			}
			OAuth2TokenResponse response;
			try {
				response = this.tokenClient.clientCredentials(this.tokenRegistration, Set.of());
			}
			catch (RuntimeException ex) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			String token = response.accessToken();
			if (token == null || token.isBlank() || containsControlCharacter(token)) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			long refreshSeconds = Math.max(0L, response.expiresInSeconds() - TOKEN_REFRESH_SKEW_SECONDS);
			this.cachedToken = new CachedToken(token, Instant.now().plusSeconds(refreshSeconds));
			return token;
		}
	}

	private void invalidateToken(String usedToken) {
		synchronized (this.tokenLock) {
			CachedToken cached = this.cachedToken;
			if (cached != null && cached.token().equals(usedToken)) {
				this.cachedToken = null;
			}
		}
	}

	private static SudarshanException mapStatus(int status) {
		if (status == 400 || status == 422) {
			return new SudarshanException(SecurityErrorCode.VALIDATION_FAILED);
		}
		if (status == 403) {
			return new SudarshanException(SecurityErrorCode.FORBIDDEN);
		}
		if (status == 404) {
			return new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		if (status == 409) {
			return new SudarshanException(SecurityErrorCode.CONFLICT);
		}
		return new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
	}

	private static URI requireHttpUri(String value, String field) {
		String text = requireText(value, field, 2048).trim();
		URI uri;
		try {
			uri = URI.create(text);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(field + " must be a valid absolute http(s) URI");
		}
		String scheme = uri.getScheme();
		if (!uri.isAbsolute() || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))
				|| uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null
				|| uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException(
					field + " must be an absolute http(s) URI without credentials, query, or fragment");
		}
		return uri;
	}

	private static String normalizeBaseUrl(URI uri) {
		String text = uri.toString();
		while (text.endsWith("/")) {
			text = text.substring(0, text.length() - 1);
		}
		return text;
	}

	private static String requireText(String value, String field, int maxLength) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
		if (value.length() > maxLength) {
			throw new IllegalArgumentException(field + " exceeds maximum length of " + maxLength);
		}
		if (containsControlCharacter(value)) {
			throw new IllegalArgumentException(field + " must not contain control characters");
		}
		return value;
	}

	private static boolean containsControlCharacter(String value) {
		for (int index = 0; index < value.length(); index++) {
			if (Character.isISOControl(value.charAt(index))) {
				return true;
			}
		}
		return false;
	}

	record TransportResponse(int status, HttpHeaders headers, String body) {
	}

	private static final class CachedToken {

		private final String token;

		private final Instant refreshAt;

		private CachedToken(String token, Instant refreshAt) {
			this.token = token;
			this.refreshAt = refreshAt;
		}

		String token() {
			return this.token;
		}

		Instant refreshAt() {
			return this.refreshAt;
		}

		@Override
		public String toString() {
			return "CachedToken[<redacted>]";
		}

	}

}
