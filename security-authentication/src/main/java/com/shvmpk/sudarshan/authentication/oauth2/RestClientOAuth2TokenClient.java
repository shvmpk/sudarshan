package com.shvmpk.sudarshan.authentication.oauth2;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Spring {@link RestClient}-backed {@link OAuth2TokenClient}.
 *
 * <p>Never logs or embeds tokens, client secrets, or raw IdP error bodies in
 * thrown exceptions. Uses bounded connect/read timeouts and supports only
 * Authorization Code + PKCE, Client Credentials, Refresh Token, RFC 7009
 * revocation, and OIDC back-channel logout.</p>
 */
public class RestClientOAuth2TokenClient implements OAuth2TokenClient {

	private static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);

	private static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(10);

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final RestClient restClient;

	public RestClientOAuth2TokenClient() {
		this(defaultRestClient());
	}

	public RestClientOAuth2TokenClient(RestClient restClient) {
		this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
	}

	public static RestClient defaultRestClient() {
		HttpClient httpClient = HttpClient.newBuilder()
			.connectTimeout(DEFAULT_CONNECT_TIMEOUT)
			.followRedirects(HttpClient.Redirect.NEVER)
			.build();
		JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
		requestFactory.setReadTimeout(DEFAULT_READ_TIMEOUT);
		return RestClient.builder().requestFactory(requestFactory).build();
	}

	@Override
	public OAuth2TokenResponse exchangeAuthorizationCode(OAuth2ClientRegistration registration, String code,
			URI redirectUri, String codeVerifier) {
		Objects.requireNonNull(registration, "registration must not be null");
		requireNonBlank(code, "code");
		Objects.requireNonNull(redirectUri, "redirectUri must not be null");
		if (!registration.isConfidential() || (codeVerifier != null && !codeVerifier.isBlank())) {
			PkceParameters.validateVerifier(codeVerifier);
		}
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", "authorization_code");
		form.add("code", code);
		form.add("redirect_uri", redirectUri.toString());
		if (codeVerifier != null && !codeVerifier.isBlank()) {
			form.add("code_verifier", codeVerifier);
		}
		return requestTokens(registration, form);
	}

	@Override
	public OAuth2TokenResponse clientCredentials(OAuth2ClientRegistration registration, Set<String> scopes) {
		Objects.requireNonNull(registration, "registration must not be null");
		if (!registration.isConfidential()) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", "client_credentials");
		addScopes(form, (scopes == null || scopes.isEmpty()) ? registration.scopes() : scopes);
		return requestTokens(registration, form);
	}

	@Override
	public OAuth2TokenResponse refreshToken(OAuth2ClientRegistration registration, String refreshToken,
			Set<String> scopes) {
		Objects.requireNonNull(registration, "registration must not be null");
		requireNonBlank(refreshToken, "refreshToken");
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", "refresh_token");
		form.add("refresh_token", refreshToken);
		if (scopes != null && !scopes.isEmpty()) {
			addScopes(form, scopes);
		}
		return requestTokens(registration, form);
	}

	@Override
	public void revokeToken(OAuth2ClientRegistration registration, String token, String tokenTypeHint) {
		Objects.requireNonNull(registration, "registration must not be null");
		if (registration.revocationEndpoint() == null) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		requireNonBlank(token, "token");
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("token", token);
		if (tokenTypeHint != null && !tokenTypeHint.isBlank()) {
			form.add("token_type_hint", tokenTypeHint.trim());
		}
		postVoid(registration.revocationEndpoint(), registration, form);
	}

	@Override
	public void logout(OAuth2ClientRegistration registration, String refreshToken) {
		Objects.requireNonNull(registration, "registration must not be null");
		if (registration.endSessionEndpoint() == null) {
			throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
		}
		requireNonBlank(refreshToken, "refreshToken");
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("refresh_token", refreshToken);
		postVoid(registration.endSessionEndpoint(), registration, form);
	}

	private OAuth2TokenResponse requestTokens(OAuth2ClientRegistration registration,
			MultiValueMap<String, String> form) {
		String body = executePost(registration.tokenEndpoint(), registration, form, true);
		return parseTokenResponse(body);
	}

	private void postVoid(URI endpoint, OAuth2ClientRegistration registration, MultiValueMap<String, String> form) {
		executePost(endpoint, registration, form, false);
	}

	private String executePost(URI endpoint, OAuth2ClientRegistration registration,
			MultiValueMap<String, String> form, boolean expectBody) {
		applyClientAuthentication(registration, form);
		RestClient.RequestBodySpec request = this.restClient.post()
			.uri(endpoint)
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.accept(MediaType.APPLICATION_JSON);
		if (registration.authenticationMethod() == OAuth2ClientAuthenticationMethod.CLIENT_SECRET_BASIC) {
			String credentials = registration.clientId() + ":" + registration.clientSecret();
			String encoded = Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
			request.header(HttpHeaders.AUTHORIZATION, "Basic " + encoded);
		}
		try {
			RestClient.ResponseSpec response = request.body(form).retrieve();
			if (!expectBody) {
				response.toBodilessEntity();
				return null;
			}
			String body = response.body(String.class);
			if (body == null || body.isBlank()) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			return body;
		}
		catch (RestClientResponseException ex) {
			if (ex.getStatusCode().is4xxClientError()) {
				throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
			}
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
		catch (RestClientException ex) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
	}

	private static void applyClientAuthentication(OAuth2ClientRegistration registration,
			MultiValueMap<String, String> form) {
		if (registration.authenticationMethod() == OAuth2ClientAuthenticationMethod.CLIENT_SECRET_POST) {
			form.add("client_id", registration.clientId());
			form.add("client_secret", registration.clientSecret());
		}
		else if (registration.authenticationMethod() == OAuth2ClientAuthenticationMethod.NONE) {
			form.add("client_id", registration.clientId());
		}
	}

	private static OAuth2TokenResponse parseTokenResponse(String body) {
		try {
			JsonNode json = JSON.readTree(body);
			if (json == null || !json.isObject()) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			String accessToken = textOrNull(json, "access_token");
			String tokenType = textOrNull(json, "token_type");
			if (accessToken == null || tokenType == null) {
				throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			}
			long expiresIn = json.has("expires_in") ? json.get("expires_in").asLong(0L) : 0L;
			if (expiresIn < 0L) {
				expiresIn = 0L;
			}
			return new OAuth2TokenResponse(
					accessToken,
					tokenType,
					expiresIn,
					Optional.ofNullable(textOrNull(json, "refresh_token")),
					Optional.ofNullable(textOrNull(json, "id_token")),
					Optional.ofNullable(textOrNull(json, "scope")));
		}
		catch (JacksonException ex) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
	}

	private static String textOrNull(JsonNode json, String field) {
		JsonNode node = json.get(field);
		if (node == null || node.isNull()) {
			return null;
		}
		String value = node.asString();
		return (value == null || value.isBlank()) ? null : value;
	}

	private static void addScopes(MultiValueMap<String, String> form, Set<String> scopes) {
		if (scopes == null || scopes.isEmpty()) {
			return;
		}
		for (String scope : scopes) {
			if (scope == null || scope.isBlank()) {
				throw new SudarshanException(SecurityErrorCode.INVALID_OAUTH_REQUEST);
			}
		}
		form.add("scope", String.join(" ", scopes));
	}

	private static void requireNonBlank(String value, String field) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
	}

}
