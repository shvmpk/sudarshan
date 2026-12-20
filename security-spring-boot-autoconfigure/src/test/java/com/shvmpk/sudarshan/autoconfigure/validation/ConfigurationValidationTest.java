package com.shvmpk.sudarshan.autoconfigure.validation;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import com.shvmpk.sudarshan.autoconfigure.config.ConfigurationTestSupport;
import com.shvmpk.sudarshan.autoconfigure.config.CorsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.JwtProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakAdminProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OAuth2Properties;
import com.shvmpk.sudarshan.autoconfigure.config.OidcProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OpaIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.RedisIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies property-level validation constraints, group isolation for disabled
 * features, locked Basic protections, and sanitized messages.
 */
class ConfigurationValidationTest {

	private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withUserConfiguration(ConfigurationTestSupport.AllPropertiesConfiguration.class);

	@Test
	void basicGroupValidatesOnlyAlwaysOnSettingsAndDisabledFeaturesNeedNoInactiveFields() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());

			Set<String> initialBasicViolations = new LinkedHashSet<>();
			for (Class<?> propertiesClass : ConfigurationTestSupport.ALL_PROPERTIES_CLASSES) {
				initialBasicViolations.addAll(messages(context.getBean(propertiesClass), ValidationGroups.Basic.class));
			}
			assertEquals(Set.of(
					ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED,
					ValidationMessages.KEYCLOAK_REALM_REQUIRED,
					ValidationMessages.KEYCLOAK_CLIENT_ID_REQUIRED,
					ValidationMessages.KEYCLOAK_ISSUER_URI_REQUIRED), initialBasicViolations);

			KeycloakProperties keycloak = context.getBean(KeycloakProperties.class);
			keycloak.setServerUrl("https://keycloak.example.test");
			keycloak.setRealm("realm");
			keycloak.setClientId("client");
			keycloak.setIssuerUri("https://keycloak.example.test/realms/realm");

			Set<String> remainingBasicViolations = new LinkedHashSet<>();
			for (Class<?> propertiesClass : ConfigurationTestSupport.ALL_PROPERTIES_CLASSES) {
				remainingBasicViolations
					.addAll(messages(context.getBean(propertiesClass), ValidationGroups.Basic.class));
			}
			assertTrue(remainingBasicViolations.isEmpty(),
					"disabled features must not require admin credentials, policy storage, tenant strategy, OPA, or Redis settings");
		});
	}

	@Test
	void inactiveFeatureObjectsHaveNoBasicGroupViolations() {
		assertTrue(messages(new KeycloakAdminProperties(), ValidationGroups.Basic.class).isEmpty());
		assertTrue(messages(new PolicyProperties(), ValidationGroups.Basic.class).isEmpty());
		assertTrue(messages(new MultitenancyProperties(), ValidationGroups.Basic.class).isEmpty());
		assertTrue(messages(new OpaIntegrationProperties(), ValidationGroups.Basic.class).isEmpty());
		assertTrue(messages(new RedisIntegrationProperties(), ValidationGroups.Basic.class).isEmpty());
	}

	@Test
	void lockedBasicProtectionsAndIsolationEnforcementFailValidationWhenDisabled() {
		SudarshanSecurityProperties root = new SudarshanSecurityProperties();
		root.setEnabled(false);
		assertEquals(Set.of(ValidationMessages.FRAMEWORK_ENABLED_LOCKED),
				messages(root, ValidationGroups.Basic.class));

		OAuth2Properties oauth2 = new OAuth2Properties();
		oauth2.setEnabled(false);
		assertEquals(Set.of(ValidationMessages.OAUTH2_ENABLED_LOCKED),
				messages(oauth2, ValidationGroups.Basic.class));

		OidcProperties oidc = new OidcProperties();
		oidc.setEnabled(false);
		assertEquals(Set.of(ValidationMessages.OIDC_ENABLED_LOCKED),
				messages(oidc, ValidationGroups.Basic.class));

		JwtProperties jwt = new JwtProperties();
		jwt.setValidateIssuer(false);
		jwt.setValidateAudience(false);
		assertEquals(Set.of(ValidationMessages.JWT_VALIDATE_ISSUER_LOCKED,
				ValidationMessages.JWT_VALIDATE_AUDIENCE_LOCKED), messages(jwt, ValidationGroups.Basic.class));

		CorsProperties cors = new CorsProperties();
		cors.setEnabled(false);
		assertEquals(Set.of(ValidationMessages.CORS_ENABLED_LOCKED),
				messages(cors, ValidationGroups.Basic.class));

		MultitenancyProperties multitenancy = new MultitenancyProperties();
		multitenancy.setEnforceIsolation(false);
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_ISOLATION_ENFORCEMENT_LOCKED),
				messages(multitenancy, ValidationGroups.Basic.class));
	}

	@Test
	void requiredKeycloakConnectionFieldsUseSanitizedMessages() {
		KeycloakProperties keycloak = new KeycloakProperties();
		keycloak.setServerUrl(" ");
		keycloak.setRealm("\t");
		keycloak.setClientId("");
		keycloak.setIssuerUri(null);

		Set<String> violations = messages(keycloak, ValidationGroups.Basic.class);
		assertEquals(Set.of(
				ValidationMessages.KEYCLOAK_SERVER_URL_REQUIRED,
				ValidationMessages.KEYCLOAK_REALM_REQUIRED,
				ValidationMessages.KEYCLOAK_CLIENT_ID_REQUIRED,
				ValidationMessages.KEYCLOAK_ISSUER_URI_REQUIRED), violations);

		keycloak.setServerUrl("https://keycloak.example.test");
		keycloak.setRealm("realm");
		keycloak.setClientId("client");
		keycloak.setIssuerUri("https://keycloak.example.test/realms/realm");
		assertTrue(messages(keycloak, ValidationGroups.Basic.class).isEmpty());
	}

	@Test
	void identityManagementGroupRequiresKeycloakAdminSettings() {
		KeycloakAdminProperties admin = new KeycloakAdminProperties();
		Set<String> violations = messages(admin, ValidationGroups.IdentityManagement.class);
		assertEquals(Set.of(
				ValidationMessages.KEYCLOAK_ADMIN_BASE_URL_REQUIRED,
				ValidationMessages.KEYCLOAK_ADMIN_CLIENT_ID_REQUIRED,
				ValidationMessages.KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED), violations);
		assertFalse(violations.stream().anyMatch(message -> message.contains("admin-secret-value")));

		admin.setBaseUrl("https://keycloak.example.test/admin");
		admin.setClientId("sudarshan-admin");
		admin.setClientSecret("admin-secret-value");
		assertTrue(messages(admin, ValidationGroups.IdentityManagement.class).isEmpty());
	}

	@Test
	void policyGroupRequiresStorageProvider() {
		PolicyProperties policy = new PolicyProperties();
		assertEquals(Set.of(ValidationMessages.POLICY_STORAGE_REQUIRED),
				messages(policy, ValidationGroups.Policy.class));

		policy.setStorage(PolicyProperties.PolicyStorageType.JPA);
		assertTrue(messages(policy, ValidationGroups.Policy.class).isEmpty());
	}

	@Test
	void multitenancyGroupsRequireStrategyAndResolverSpecificSettings() {
		MultitenancyProperties multitenancy = new MultitenancyProperties();
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_STRATEGY_REQUIRED),
				messages(multitenancy, ValidationGroups.Multitenancy.class));

		multitenancy.setStrategy(MultitenancyProperties.Strategy.TOKEN_CLAIMS);
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_CLAIM_NAME_REQUIRED),
				messages(multitenancy, ValidationGroups.MultitenancyTokenClaims.class));
		multitenancy.setClaimName("tenant_id");
		assertTrue(messages(multitenancy, ValidationGroups.MultitenancyTokenClaims.class).isEmpty());
		assertTrue(messages(multitenancy, ValidationGroups.Multitenancy.class).isEmpty());

		multitenancy.setStrategy(MultitenancyProperties.Strategy.SUBDOMAIN);
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_BASE_DOMAIN_REQUIRED),
				messages(multitenancy, ValidationGroups.MultitenancySubdomain.class));
		multitenancy.setBaseDomain("example.test");
		assertTrue(messages(multitenancy, ValidationGroups.MultitenancySubdomain.class).isEmpty());

		multitenancy.setStrategy(MultitenancyProperties.Strategy.HEADER);
		assertEquals(Set.of(ValidationMessages.MULTITENANCY_HEADER_NAME_REQUIRED),
				messages(multitenancy, ValidationGroups.MultitenancyHeader.class));
		multitenancy.setHeaderName("X-Tenant-Id");
		assertTrue(messages(multitenancy, ValidationGroups.MultitenancyHeader.class).isEmpty());
	}

	@Test
	void optionalIntegrationGroupsRequireConnectionSettings() {
		OpaIntegrationProperties opa = new OpaIntegrationProperties();
		assertEquals(Set.of(ValidationMessages.OPA_BASE_URL_REQUIRED),
				messages(opa, ValidationGroups.OpaIntegration.class));
		opa.setBaseUrl("https://opa.example.test");
		assertTrue(messages(opa, ValidationGroups.OpaIntegration.class).isEmpty());

		RedisIntegrationProperties redis = new RedisIntegrationProperties();
		assertEquals(Set.of(ValidationMessages.REDIS_URL_REQUIRED),
				messages(redis, ValidationGroups.RedisIntegration.class));
		redis.setUrl("rediss://redis.example.test:6379/0");
		assertTrue(messages(redis, ValidationGroups.RedisIntegration.class).isEmpty());
	}

	@Test
	void jwtValidationSettingsRejectUnsafeAlgorithmsTimeClaimsAndAudienceValues() {
		JwtProperties emptyAlgorithms = new JwtProperties();
		emptyAlgorithms.setAllowedAlgorithms(List.of());
		assertEquals(Set.of(ValidationMessages.JWT_ALLOWED_ALGORITHMS_INVALID),
				messages(emptyAlgorithms, ValidationGroups.Basic.class));

		for (String unsafe : List.of("none", "HS256", "HS512", "EdDSA", "RSA", "", " ")) {
			JwtProperties jwt = new JwtProperties();
			jwt.setAllowedAlgorithms(List.of("RS256", unsafe));
			assertEquals(Set.of(ValidationMessages.JWT_ALLOWED_ALGORITHMS_INVALID),
					messages(jwt, ValidationGroups.Basic.class), "algorithm=" + unsafe);
		}
		JwtProperties mixedCase = new JwtProperties();
		mixedCase.setAllowedAlgorithms(List.of("rs256", "ps384", "es512"));
		assertTrue(messages(mixedCase, ValidationGroups.Basic.class).isEmpty());

		for (String invalidUri : List.of("ftp://keycloak.example.test/jwks",
				"https://user:secret@keycloak.example.test/jwks",
				"https://keycloak.example.test/jwks?token=secret",
				"https://keycloak.example.test/jwks#fragment",
				"keycloak.example.test/jwks", "not a uri")) {
			JwtProperties jwt = new JwtProperties();
			jwt.setJwkSetUri(invalidUri);
			Set<String> violations = messages(jwt, ValidationGroups.Basic.class);
			assertEquals(Set.of(ValidationMessages.JWT_JWK_SET_URI_INVALID), violations);
			assertFalse(violations.iterator().next().contains("secret"));
		}
		JwtProperties blankUri = new JwtProperties();
		blankUri.setJwkSetUri("   ");
		assertNull(blankUri.getJwkSetUri());
		assertTrue(messages(blankUri, ValidationGroups.Basic.class).isEmpty());

		for (java.time.Duration invalidSkew : List.of(java.time.Duration.ofSeconds(-1),
				java.time.Duration.ofSeconds(301), java.time.Duration.ofMinutes(6))) {
			JwtProperties jwt = new JwtProperties();
			jwt.setClockSkew(invalidSkew);
			assertEquals(Set.of(ValidationMessages.JWT_CLOCK_SKEW_INVALID),
					messages(jwt, ValidationGroups.Basic.class), "clockSkew=" + invalidSkew);
		}
		JwtProperties zeroSkew = new JwtProperties();
		zeroSkew.setClockSkew(java.time.Duration.ZERO);
		assertTrue(messages(zeroSkew, ValidationGroups.Basic.class).isEmpty());
		JwtProperties maxSkew = new JwtProperties();
		maxSkew.setClockSkew(java.time.Duration.ofMinutes(5));
		assertTrue(messages(maxSkew, ValidationGroups.Basic.class).isEmpty());
		JwtProperties nullSkew = new JwtProperties();
		nullSkew.setClockSkew(null);
		assertEquals(Set.of(ValidationMessages.JWT_CLOCK_SKEW_INVALID),
				messages(nullSkew, ValidationGroups.Basic.class));

		for (List<String> claims : List.<List<String>>of(List.of(), List.of("sub"), List.of("exp"),
				List.of("sub", " "), List.of("exp", " "))) {
			JwtProperties jwt = new JwtProperties();
			jwt.setRequiredClaims(claims);
			assertEquals(Set.of(ValidationMessages.JWT_REQUIRED_CLAIMS_INVALID),
					messages(jwt, ValidationGroups.Basic.class), "claims=" + claims);
		}
		JwtProperties extraClaims = new JwtProperties();
		extraClaims.setRequiredClaims(List.of("sub", "exp", "azp"));
		assertTrue(messages(extraClaims, ValidationGroups.Basic.class).isEmpty());

		JwtProperties emptyTypes = new JwtProperties();
		emptyTypes.setAllowedTokenTypes(List.of());
		assertEquals(Set.of(ValidationMessages.JWT_ALLOWED_TOKEN_TYPES_INVALID),
				messages(emptyTypes, ValidationGroups.Basic.class));
		JwtProperties blankType = new JwtProperties();
		blankType.setAllowedTokenTypes(List.of("JWT", " "));
		assertEquals(Set.of(ValidationMessages.JWT_ALLOWED_TOKEN_TYPES_INVALID),
				messages(blankType, ValidationGroups.Basic.class));

		for (String blankTokenType : List.of("", "   ")) {
			JwtProperties jwt = new JwtProperties();
			jwt.setTokenType(blankTokenType);
			assertEquals(Set.of(ValidationMessages.JWT_TOKEN_TYPE_INVALID),
					messages(jwt, ValidationGroups.Basic.class));
		}
		JwtProperties nullTokenType = new JwtProperties();
		nullTokenType.setTokenType(null);
		assertEquals(Set.of(ValidationMessages.JWT_TOKEN_TYPE_INVALID),
				messages(nullTokenType, ValidationGroups.Basic.class));

		JwtProperties blankAudience = new JwtProperties();
		blankAudience.setAudiences(List.of("customer-api", " "));
		assertEquals(Set.of(ValidationMessages.JWT_AUDIENCES_INVALID),
				messages(blankAudience, ValidationGroups.Basic.class));
		JwtProperties validAudience = new JwtProperties();
		validAudience.setAudiences(List.of("customer-api"));
		assertTrue(messages(validAudience, ValidationGroups.Basic.class).isEmpty());
	}

@Test
	void corsAcceptsOnlyExplicitHttpOriginsWithoutWildcardsOrUserInfoOrPaths() {
		List<String> invalidOrigins = List.of(
				"*",
				"https://*.example.test",
				"https://user:password@app.example.test",
				"https://app.example.test/path",
				"https://app.example.test/",
				"https://app.example.test?next=/",
				"https://app.example.test#fragment",
				"ftp://app.example.test",
				"app.example.test",
				"",
				"https://app.example.test,https://other.example.test");

		for (String origin : invalidOrigins) {
			CorsProperties cors = new CorsProperties();
			cors.setAllowedOrigins(List.of(origin));
			cors.setAllowCredentials(true);
			Set<String> violations = messages(cors, ValidationGroups.Basic.class);
			assertEquals(Set.of(ValidationMessages.CORS_ORIGINS_INVALID), violations, "origin=" + origin);
			if (!origin.isEmpty()) {
				assertFalse(violations.iterator().next().contains(origin),
						"validation messages must not echo the rejected origin");
			}
		}

		CorsProperties withNullOrMixedList = new CorsProperties();
		withNullOrMixedList.setAllowedOrigins(Arrays.asList("https://app.example.test", null));
		assertEquals(Set.of(ValidationMessages.CORS_ORIGINS_INVALID),
				messages(withNullOrMixedList, ValidationGroups.Basic.class));

		CorsProperties valid = new CorsProperties();
		valid.setAllowedOrigins(List.of("https://app.example.test", "http://localhost:5173"));
		valid.setAllowCredentials(true);
		assertTrue(messages(valid, ValidationGroups.Basic.class).isEmpty());
	}

	private static Set<String> messages(Object bean, Class<?>... groups) {
		return VALIDATOR.validate(bean, groups)
			.stream()
			.map(ConstraintViolation::getMessage)
			.collect(Collectors.toCollection(LinkedHashSet::new));
	}
}
