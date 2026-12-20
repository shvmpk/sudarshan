package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.jwt.IssuerRoutingJwtDecoder;
import com.shvmpk.sudarshan.authentication.jwt.JwtAttributeConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;
import com.shvmpk.sudarshan.authentication.jwt.JwtGroupConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtRoleConverter;
import com.shvmpk.sudarshan.authentication.jwt.JwtValidationSettings;
import com.shvmpk.sudarshan.autoconfigure.config.JwtProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.authentication.jwt.SudarshanJwtDecoderFactory;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakAttributeConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakGroupConverter;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakRoleConverter;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SudarshanJwtAutoConfigurationTest {

	private static final String DEFAULT_ISSUER = "https://keycloak.example.test/realms/customer-realm";

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanJwtAutoConfiguration.class))
		.withUserConfiguration(PropertiesConfiguration.class);

	@Test
	void registersDefaultDecoderConvertersAndContextFactory() {
		this.contextRunner.withPropertyValues(keycloakDefaults()).run(context -> {
			assertNull(context.getStartupFailure());
			assertInstanceOf(org.springframework.security.oauth2.jwt.SupplierJwtDecoder.class,
					context.getBean(JwtDecoder.class));
			assertInstanceOf(KeycloakRoleConverter.class, context.getBean(JwtRoleConverter.class));
			assertInstanceOf(KeycloakGroupConverter.class, context.getBean(JwtGroupConverter.class));
			assertInstanceOf(KeycloakAttributeConverter.class, context.getBean(JwtAttributeConverter.class));
			assertNotNull(context.getBean(JwtAuthenticationContextFactory.class));
			assertEquals(1, context.getBeansOfType(JwtDecoder.class).size());

			AuthenticationContext authenticationContext = context.getBean(JwtAuthenticationContextFactory.class)
				.convert(Jwt.withTokenValue("raw-token-value")
					.header("typ", "JWT")
					.subject("alice")
					.issuer(DEFAULT_ISSUER)
					.claim("azp", "customer-api")
					.claim("realm_access", Map.of("roles", List.of("customer-user")))
					.claim("resource_access", Map.of(
							"customer-api", Map.of("roles", List.of("api-user")),
							"unrelated-client", Map.of("roles", List.of("must-not-be-mapped"))))
					.claim("groups", List.of("customer-group"))
					.claim("acr", "1")
					.claim("jti", "must-not-be-an-attribute")
					.build());

			assertEquals("alice", authenticationContext.subject());
			assertEquals(DEFAULT_ISSUER, authenticationContext.issuer().orElseThrow());
			assertEquals("customer-api", authenticationContext.clientId().orElseThrow());
			assertEquals(Set.of("customer-user", "api-user"), authenticationContext.roles());
			assertEquals(Set.of("customer-group"), authenticationContext.groups());
			assertEquals(Map.of("acr", "1"), authenticationContext.attributes());
		});
	}

	@Test
	void registersRoutingDecoderAndConfiguredClientRoleConverterForAdditionalClients() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues(
					"enterprise.security.keycloak.clients[0].realm=partner-realm",
					"enterprise.security.keycloak.clients[0].client-id=partner-api",
					"enterprise.security.keycloak.clients[0].issuer-uri=https://keycloak.example.test/realms/partner-realm")
			.run(context -> {
				assertNull(context.getStartupFailure());
				JwtDecoder decoder = context.getBean(JwtDecoder.class);
				IssuerRoutingJwtDecoder routing = assertInstanceOf(IssuerRoutingJwtDecoder.class, decoder);
				assertEquals(Set.of(DEFAULT_ISSUER, "https://keycloak.example.test/realms/partner-realm"),
						routing.issuers());

				AuthenticationContext authenticationContext = context.getBean(JwtAuthenticationContextFactory.class)
					.convert(Jwt.withTokenValue("raw-token-value")
						.header("typ", "JWT")
						.subject("alice")
						.claim("resource_access", Map.of(
								"customer-api", Map.of("roles", List.of("primary-role")),
								"partner-api", Map.of("roles", List.of("partner-role")),
								"unrelated-client", Map.of("roles", List.of("ignored"))))
						.build());
				assertEquals(Set.of("primary-role", "partner-role"), authenticationContext.roles());
			});
	}

	@Test
	void mergesClientRegistrationsSharingAnIssuer() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues(
					"enterprise.security.keycloak.clients[0].realm=customer-realm",
					"enterprise.security.keycloak.clients[0].client-id=customer-web",
					"enterprise.security.keycloak.clients[0].issuer-uri=" + DEFAULT_ISSUER)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertInstanceOf(org.springframework.security.oauth2.jwt.SupplierJwtDecoder.class,
						context.getBean(JwtDecoder.class));
				assertEquals(Set.of("api-role", "web-role"),
						context.getBean(JwtAuthenticationContextFactory.class)
							.convert(Jwt.withTokenValue("raw-token-value")
								.header("typ", "JWT")
								.subject("alice")
								.claim("resource_access", Map.of(
										"customer-api", Map.of("roles", List.of("api-role")),
										"customer-web", Map.of("roles", List.of("web-role"))))
								.build())
							.roles());
			});
	}

	@Test
	void explicitJwkSetUriProducesDirectDecoderWithoutDiscovery() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues("enterprise.security.jwt.jwk-set-uri=https://keys.example.test/jwks")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertInstanceOf(NimbusJwtDecoder.class, context.getBean(JwtDecoder.class));
			});
	}

	@Test
	void applicationDefinedBeansReplaceAllFrameworkDefaults() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withUserConfiguration(CustomJwtBeansConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean(CustomJwtDecoder.class), context.getBean(JwtDecoder.class));
				assertSame(context.getBean(CustomRoleConverter.class), context.getBean(JwtRoleConverter.class));
				assertSame(context.getBean(CustomGroupConverter.class), context.getBean(JwtGroupConverter.class));
				assertSame(context.getBean(CustomAttributeConverter.class), context.getBean(JwtAttributeConverter.class));
				assertNotNull(context.getBean(JwtAuthenticationContextFactory.class));
				assertFalse(context.containsBean("sudarshanJwtDecoder"));
				assertFalse(context.containsBean("keycloakRoleConverter"));
				assertFalse(context.containsBean("keycloakGroupConverter"));
				assertFalse(context.containsBean("keycloakAttributeConverter"));
				assertFalse(context.containsBean("jwtAuthenticationContextFactory"));

				AuthenticationContext converted = context.getBean(JwtAuthenticationContextFactory.class)
					.convert(Jwt.withTokenValue("raw-token-value")
						.header("typ", "JWT")
						.subject("alice")
						.build());
				assertEquals(Set.of("custom-role"), converted.roles());
				assertEquals(Set.of("custom-group"), converted.groups());
				assertEquals(Map.of("custom", "custom-value"), converted.attributes());
			});
	}

	@Test
	void applicationDefinedRoleConverterIsUsedByDefaultContextFactory() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withUserConfiguration(CustomRoleOnlyConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean(CustomRoleConverter.class), context.getBean(JwtRoleConverter.class));
				assertInstanceOf(KeycloakGroupConverter.class, context.getBean(JwtGroupConverter.class));
				assertInstanceOf(KeycloakAttributeConverter.class, context.getBean(JwtAttributeConverter.class));
				AuthenticationContext converted = context.getBean(JwtAuthenticationContextFactory.class)
					.convert(Jwt.withTokenValue("raw-token-value")
						.header("typ", "JWT")
						.subject("alice")
						.claim("realm_access", Map.of("roles", List.of("framework-role")))
						.build());
				assertEquals(Set.of("custom-role"), converted.roles());
			});
	}

	@Test
	void missingIssuerOrClientIdFailsStartupWithSanitizedConfigurationError() {
		for (String[] properties : List.of(
				new String[] { "enterprise.security.keycloak.client-id=customer-api" },
				new String[] { "enterprise.security.keycloak.issuer-uri=" + DEFAULT_ISSUER })) {
			this.contextRunner.withPropertyValues(properties).run(context -> {
				Throwable failure = context.getStartupFailure();
				assertNotNull(failure);
				SudarshanConfigurationException cause = findCause(failure, SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages()
					.contains("enterprise.security.keycloak.issuer-uri and client-id must be configured for JWT validation"),
						() -> "unexpected messages: " + cause.getMessages());
				assertFalse(String.valueOf(failure.getMessage()).contains("customer-api")
						|| String.valueOf(failure.getMessage()).contains(DEFAULT_ISSUER));
			});
		}
	}

	@Test
	void missingClientIdFailsRoleConverterWhenDecoderIsOverridden() {
		this.contextRunner.withUserConfiguration(CustomDecoderOnlyConfiguration.class).run(context -> {
			Throwable failure = context.getStartupFailure();
			assertNotNull(failure);
			SudarshanConfigurationException cause = findCause(failure, SudarshanConfigurationException.class);
			assertNotNull(cause);
			assertTrue(cause.getMessages()
				.contains("enterprise.security.keycloak.client-id must be configured for role extraction"),
					() -> "unexpected messages: " + cause.getMessages());
		});
	}

	@Test
	void invalidAdditionalClientRegistrationFailsStartup() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues(
					"enterprise.security.keycloak.clients[0].realm=partner-realm",
					"enterprise.security.keycloak.clients[0].issuer-uri=https://keycloak.example.test/realms/partner-realm")
			.run(context -> {
				Throwable failure = context.getStartupFailure();
				assertNotNull(failure);
				SudarshanConfigurationException cause = findCause(failure, SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages()
					.contains("enterprise.security.keycloak.clients entries require realm, client-id, and issuer-uri"));
			});
	}

	@Test
	void conflictingJwkSetUrisForSharedIssuerFailStartup() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues(
					"enterprise.security.jwt.jwk-set-uri=https://keys-a.example.test/jwks",
					"enterprise.security.keycloak.clients[0].realm=customer-realm",
					"enterprise.security.keycloak.clients[0].client-id=customer-web",
					"enterprise.security.keycloak.clients[0].issuer-uri=" + DEFAULT_ISSUER,
					"enterprise.security.keycloak.clients[0].jwk-set-uri=https://keys-b.example.test/jwks")
			.run(context -> {
				Throwable failure = context.getStartupFailure();
				assertNotNull(failure);
				SudarshanConfigurationException cause = findCause(failure, SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages().contains("Clients sharing an issuer must use the same effective JWK Set URI"),
						() -> "unexpected messages: " + cause.getMessages());
			});
	}

	@Test
	void blankAudienceFailsStartup() {
		this.contextRunner.withPropertyValues(keycloakDefaults())
			.withPropertyValues("enterprise.security.jwt.audiences[0]= ")
			.run(context -> {
				Throwable failure = context.getStartupFailure();
				assertNotNull(failure);
				SudarshanConfigurationException cause = findCause(failure, SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages().contains("JWT audiences must not contain blank values"),
						() -> "unexpected messages: " + cause.getMessages());
			});
	}

	@Test
	void missingKeycloakRoleConverterClassSkipsJwtAutoConfiguration() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SudarshanJwtAutoConfiguration.class))
			.withUserConfiguration(PropertiesConfiguration.class)
			.withClassLoader(new FilteredClassLoader(KeycloakRoleConverter.class))
			.withPropertyValues(keycloakDefaults())
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.containsBean("sudarshanJwtDecoder"));
				assertFalse(context.containsBean("keycloakRoleConverter"));
				assertTrue(context.getBeansOfType(JwtDecoder.class).isEmpty());
			});
	}

	@Test
	void buildDecoderValidatesSettingsDirectlyAndKeepsDetailsSanitized() {
		KeycloakProperties keycloak = new KeycloakProperties();
		keycloak.setIssuerUri(DEFAULT_ISSUER);
		keycloak.setClientId("customer-api");
		JwtProperties jwt = new JwtProperties();

		SudarshanConfigurationException missingClient = org.junit.jupiter.api.Assertions.assertThrows(
				SudarshanConfigurationException.class,
				() -> SudarshanJwtAutoConfiguration.buildDecoder(missingClientId(keycloak), jwt));
		assertTrue(missingClient.getMessages()
			.contains("enterprise.security.keycloak.issuer-uri and client-id must be configured for JWT validation"));

		JwtProperties blankAudiences = new JwtProperties();
		blankAudiences.setAudiences(java.util.Arrays.asList("customer-api", " "));
		SudarshanConfigurationException blankAudience = org.junit.jupiter.api.Assertions.assertThrows(
				SudarshanConfigurationException.class,
				() -> SudarshanJwtAutoConfiguration.buildDecoder(keycloak, blankAudiences));
		assertTrue(blankAudience.getMessages().contains("JWT audiences must not contain blank values"));

		KeycloakProperties conflicting = new KeycloakProperties();
		conflicting.setIssuerUri(DEFAULT_ISSUER);
		conflicting.setClientId("customer-api");
		KeycloakProperties.Client client = new KeycloakProperties.Client();
		client.setRealm("customer-realm");
		client.setClientId("customer-web");
		client.setIssuerUri(DEFAULT_ISSUER);
		client.setJwkSetUri("https://keys-b.example.test/jwks");
		conflicting.setClients(List.of(client));
		JwtProperties jwtWithKeys = new JwtProperties();
		jwtWithKeys.setJwkSetUri("https://keys-a.example.test/jwks");
		SudarshanConfigurationException conflict = org.junit.jupiter.api.Assertions.assertThrows(
				SudarshanConfigurationException.class,
				() -> SudarshanJwtAutoConfiguration.buildDecoder(conflicting, jwtWithKeys));
		assertTrue(conflict.getMessages().contains("Clients sharing an issuer must use the same effective JWK Set URI"));
		assertFalse(conflict.getMessages().toString().contains("keys-a.example.test"));
		assertFalse(conflict.getMessages().toString().contains("keys-b.example.test"));
	}

	@Test
	void decoderCanBeBuiltForAnExplicitLocalJwksUriWithoutDiscoveryOrNetwork() {
		JwtValidationSettings settings = JwtValidationSettings.builder()
			.issuer(DEFAULT_ISSUER)
			.jwkSetUri("https://keys.example.test/jwks")
			.audience("customer-api")
			.build();
		assertInstanceOf(NimbusJwtDecoder.class, SudarshanJwtDecoderFactory.create(settings));
	}

	private static KeycloakProperties missingClientId(KeycloakProperties source) {
		KeycloakProperties copy = new KeycloakProperties();
		copy.setIssuerUri(source.getIssuerUri());
		return copy;
	}

	private static String[] keycloakDefaults() {
		return new String[] {
				"enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=" + DEFAULT_ISSUER };
	}

	private static <T extends Throwable> T findCause(Throwable failure, Class<T> type) {
		java.util.Set<Throwable> seen = new java.util.HashSet<>();
		for (Throwable current = failure; current != null && seen.add(current); current = current.getCause()) {
			if (type.isInstance(current)) {
				return type.cast(current);
			}
		}
		return null;
	}

	@Configuration(proxyBeanMethods = false)
	@EnableConfigurationProperties({ KeycloakProperties.class, JwtProperties.class })
	static class PropertiesConfiguration {
	}

	@Configuration(proxyBeanMethods = false)
	static class CustomJwtBeansConfiguration {

		@Bean
		CustomJwtDecoder customJwtDecoder() {
			return new CustomJwtDecoder();
		}

		@Bean
		CustomRoleConverter customRoleConverter() {
			return new CustomRoleConverter();
		}

		@Bean
		CustomGroupConverter customGroupConverter() {
			return new CustomGroupConverter();
		}

		@Bean
		CustomAttributeConverter customAttributeConverter() {
			return new CustomAttributeConverter();
		}

		@Bean
		JwtAuthenticationContextFactory customContextFactory(List<JwtRoleConverter> roles,
				List<JwtGroupConverter> groups, List<JwtAttributeConverter> attributes) {
			return new JwtAuthenticationContextFactory(roles, groups, attributes);
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomRoleOnlyConfiguration {

		@Bean
		CustomRoleConverter customRoleConverter() {
			return new CustomRoleConverter();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomDecoderOnlyConfiguration {

		@Bean
		CustomJwtDecoder customJwtDecoder() {
			return new CustomJwtDecoder();
		}

	}

	static class CustomJwtDecoder implements JwtDecoder {

		@Override
		public Jwt decode(String token) {
			throw new UnsupportedOperationException("test decoder");
		}

	}

	static class CustomRoleConverter implements JwtRoleConverter {

		@Override
		public java.util.Collection<String> convert(Jwt jwt) {
			return List.of("custom-role");
		}

	}

	static class CustomGroupConverter implements JwtGroupConverter {

		@Override
		public java.util.Collection<String> convert(Jwt jwt) {
			return List.of("custom-group");
		}

	}

	static class CustomAttributeConverter implements JwtAttributeConverter {

		@Override
		public Map<String, Object> convert(Jwt jwt) {
			return Map.of("custom", "custom-value");
		}

	}

}
