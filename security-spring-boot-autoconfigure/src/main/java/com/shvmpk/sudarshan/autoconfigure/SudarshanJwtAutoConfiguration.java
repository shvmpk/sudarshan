package com.shvmpk.sudarshan.autoconfigure;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.jwt.IssuerRoutingJwtDecoder;
import com.shvmpk.sudarshan.authentication.jwt.JwtAttributeConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;
import com.shvmpk.sudarshan.authentication.jwt.JwtGroupConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtRoleConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtValidationSettings;
import com.shvmpk.sudarshan.authentication.jwt.SudarshanJwtDecoderFactory;
import com.shvmpk.sudarshan.autoconfigure.config.JwtProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties.Client;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakAttributeConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakGroupConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakRoleConverter;

import org.springframework.beans.factory.ObjectProvider;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.jwt.JwtDecoder;

/**
 * Basic JWT resource-server validation auto-configuration.
 *
 * <p>
 * Runs after configuration binding/startup validation and before Spring Boot's OAuth2
 * resource-server auto-configuration, so the framework decoder and claim converters
 * become the secure defaults while remaining replaceable via
 * {@code @ConditionalOnMissingBean}.
 * </p>
 */
@AutoConfiguration(after = SudarshanAutoConfiguration.class, before = SudarshanOptionalFeatureAutoConfiguration.class,
		beforeName = "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration")
@ConditionalOnClass({ JwtDecoder.class, KeycloakRoleConverter.class })
public class SudarshanJwtAutoConfiguration {

	/**
	 * Framework JWT decoder configured with allowed algorithms, issuer, audience,
	 * timestamp, required-claim, and token type/use validation. Supports multiple
	 * configured realms/clients by routing on issuer.
	 * @param keycloak Keycloak connection settings
	 * @param jwt JWT validation settings
	 * @return JWT decoder
	 */
	@Bean
	@ConditionalOnMissingBean(JwtDecoder.class)
	JwtDecoder sudarshanJwtDecoder(KeycloakProperties keycloak, JwtProperties jwt) {
		return buildDecoder(keycloak, jwt);
	}

	/**
	 * Default Keycloak role extractor. Extracts realm roles and client roles for
	 * configured client identifiers only.
	 * @param keycloak Keycloak client registrations
	 * @return role converter
	 */
	@Bean
	@ConditionalOnMissingBean(JwtRoleConverter.class)
	JwtRoleConverter keycloakRoleConverter(KeycloakProperties keycloak) {
		return new KeycloakRoleConverter(configuredClientIds(keycloak));
	}

	/**
	 * Default Keycloak group extractor.
	 * @return group converter
	 */
	@Bean
	@ConditionalOnMissingBean(JwtGroupConverter.class)
	JwtGroupConverter keycloakGroupConverter() {
		return new KeycloakGroupConverter();
	}

	/**
	 * Default Keycloak attribute extractor copying an explicit safe claim allowlist only.
	 * When multi-tenancy is enabled with a configured {@code claim-name}, that claim is
	 * included automatically so token-based tenant resolution and membership validation
	 * work without overriding the converter bean.
	 * @param multitenancyProvider optional multi-tenancy properties
	 * @return attribute converter
	 */
	@Bean
	@ConditionalOnMissingBean(JwtAttributeConverter.class)
	JwtAttributeConverter keycloakAttributeConverter(ObjectProvider<MultitenancyProperties> multitenancyProvider) {
		List<String> claims = new ArrayList<>(List.of("acr", "amr", "scope"));
		MultitenancyProperties multitenancy = multitenancyProvider.getIfAvailable();
		if (multitenancy != null && multitenancy.isEnabled() && !isBlank(multitenancy.getClaimName())) {
			String tenantClaim = multitenancy.getClaimName().trim();
			if (!claims.contains(tenantClaim)) {
				claims.add(tenantClaim);
			}
		}
		return new KeycloakAttributeConverter(claims);
	}

	/**
	 * Factory converting validated JWTs into the immutable framework
	 * {@code AuthenticationContext} through the configured converters.
	 * @param roleConverters role converters
	 * @param groupConverters group converters
	 * @param attributeConverters attribute converters
	 * @return authentication context factory
	 */
	@Bean
	@ConditionalOnMissingBean
	JwtAuthenticationContextFactory jwtAuthenticationContextFactory(List<JwtRoleConverter> roleConverters,
			List<JwtGroupConverter> groupConverters, List<JwtAttributeConverter> attributeConverters) {
		return new JwtAuthenticationContextFactory(roleConverters, groupConverters, attributeConverters);
	}

	static JwtDecoder buildDecoder(KeycloakProperties keycloak, JwtProperties jwt) {
		if (isBlank(keycloak.getIssuerUri()) || isBlank(keycloak.getClientId())) {
			throw new SudarshanConfigurationException(
					"enterprise.security.keycloak.issuer-uri and client-id must be configured for JWT validation");
		}
		Map<String, Registration> registrations = new LinkedHashMap<>();
		List<String> primaryAudiences = (jwt.getAudiences().isEmpty()) ? List.of(keycloak.getClientId().trim())
				: trimmed(jwt.getAudiences());
		mergeRegistration(registrations, keycloak.getIssuerUri().trim(), jwt.getJwkSetUri(), primaryAudiences);

		for (Client client : keycloak.getClients()) {
			if (client == null || isBlank(client.getRealm()) || isBlank(client.getClientId())
					|| isBlank(client.getIssuerUri())) {
				throw new SudarshanConfigurationException(
						"enterprise.security.keycloak.clients entries require realm, client-id, and issuer-uri");
			}
			String effectiveJwkSetUri = (client.getJwkSetUri() != null) ? client.getJwkSetUri() : jwt.getJwkSetUri();
			List<String> audiences = client.getAudiences().isEmpty() ? List.of(client.getClientId().trim())
					: trimmed(client.getAudiences());
			mergeRegistration(registrations, client.getIssuerUri().trim(), effectiveJwkSetUri, audiences);
		}

		Map<String, JwtDecoder> decoders = new LinkedHashMap<>();
		for (Map.Entry<String, Registration> entry : registrations.entrySet()) {
			Registration registration = entry.getValue();
			JwtValidationSettings settings = JwtValidationSettings.builder()
				.issuer(entry.getKey())
				.jwkSetUri(registration.jwkSetUri())
				.audiences(new ArrayList<>(registration.audiences()))
				.allowedAlgorithms(jwt.getAllowedAlgorithms())
				.requiredClaims(jwt.getRequiredClaims())
				.allowedTokenTypes(jwt.getAllowedTokenTypes())
				.tokenType(jwt.getTokenType())
				.clockSkew(jwt.getClockSkew())
				.build();
			decoders.put(entry.getKey(), SudarshanJwtDecoderFactory.create(settings));
		}
		if (decoders.size() == 1) {
			return decoders.values().iterator().next();
		}
		return new IssuerRoutingJwtDecoder(decoders);
	}

	private static void mergeRegistration(Map<String, Registration> registrations, String issuer, String jwkSetUri,
			List<String> audiences) {
		Registration existing = registrations.get(issuer);
		if (existing == null) {
			registrations.put(issuer, new Registration(jwkSetUri, new LinkedHashSet<>(audiences)));
			return;
		}
		if (!Objects.equals(existing.jwkSetUri(), jwkSetUri)) {
			throw new SudarshanConfigurationException(
					"Clients sharing an issuer must use the same effective JWK Set URI");
		}
		existing.audiences().addAll(audiences);
	}

	static Set<String> configuredClientIds(KeycloakProperties keycloak) {
		Set<String> clientIds = new LinkedHashSet<>();
		if (!isBlank(keycloak.getClientId())) {
			clientIds.add(keycloak.getClientId().trim());
		}
		for (Client client : keycloak.getClients()) {
			if (client != null && !isBlank(client.getClientId())) {
				clientIds.add(client.getClientId().trim());
			}
		}
		if (clientIds.isEmpty()) {
			throw new SudarshanConfigurationException(
					"enterprise.security.keycloak.client-id must be configured for role extraction");
		}
		return clientIds;
	}

	private static List<String> trimmed(List<String> values) {
		List<String> copy = new ArrayList<>();
		for (String value : values) {
			if (value == null || value.isBlank()) {
				throw new SudarshanConfigurationException("JWT audiences must not contain blank values");
			}
			copy.add(value.trim());
		}
		return copy;
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	private record Registration(String jwkSetUri, Set<String> audiences) {
	}

}
