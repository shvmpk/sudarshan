package com.shvmpk.sudarshan.integration.modularity;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import com.shvmpk.sudarshan.abac.AbacAuthorizationContributor;
import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.autoconfigure.SudarshanAuditPersistenceAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.SudarshanErrorHandlingAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanJwtAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanMultitenancyPersistenceAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanObservabilityAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanOpenApiAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanOptionalFeatureAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanPolicyPersistenceAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanRedisAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanSecurityFilterChainAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;
import com.shvmpk.sudarshan.core.observability.SecurityTracer;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator;
import com.shvmpk.sudarshan.keycloak.sso.KeycloakSsoService;
import com.shvmpk.sudarshan.policy.PolicyManager;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyClient;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end modularity, preset precedence, missing-module, disabled-isolation, and
 * startup validation matrix (T8.2, T8.4).
 */
class PresetOverrideAndValidationMatrixTest {

	private static final String[] BASE_PROPS = {
			"enterprise.security.keycloak.server-url=https://keycloak.example.test",
			"enterprise.security.keycloak.realm=demo", "enterprise.security.keycloak.client-id=demo-api",
			"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/demo" };

	private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, SecurityFilterAutoConfiguration.class,
				ServletWebSecurityAutoConfiguration.class, SudarshanAutoConfiguration.class,
				SudarshanErrorHandlingAutoConfiguration.class, SudarshanJwtAutoConfiguration.class,
				SudarshanSecurityFilterChainAutoConfiguration.class, SudarshanOpenApiAutoConfiguration.class,
				SudarshanPolicyPersistenceAutoConfiguration.class,
				SudarshanMultitenancyPersistenceAutoConfiguration.class,
				SudarshanAuditPersistenceAutoConfiguration.class, SudarshanRedisAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class, SudarshanObservabilityAutoConfiguration.class))
		.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
		.withPropertyValues(BASE_PROPS);

	static Stream<Arguments> optionalModuleMatrix() {
		return Stream.of(
				Arguments.of("security-authorization", "com.shvmpk.sudarshan.authorization.AuthorizationModule",
						new String[] { "enterprise.security.authorization.enabled=true",
								"enterprise.security.authorization.rbac.enabled=true" }),
				Arguments.of("security-abac", "com.shvmpk.sudarshan.abac.AbacModule",
						new String[] { "enterprise.security.authorization.enabled=true",
								"enterprise.security.authorization.abac.enabled=true" }),
				Arguments.of("security-policy", "com.shvmpk.sudarshan.policy.PolicyModule",
						new String[] { "enterprise.security.policy.enabled=true",
								"enterprise.security.policy.storage=custom" }),
				Arguments.of("security-multitenancy", "com.shvmpk.sudarshan.multitenancy.MultitenancyModule",
						new String[] { "enterprise.security.multitenancy.enabled=true",
								"enterprise.security.multitenancy.strategy=token-claims",
								"enterprise.security.multitenancy.claim-name=tenant_id" }),
				Arguments.of("security-audit", "com.shvmpk.sudarshan.audit.AuditModule",
						new String[] { "enterprise.security.audit.enabled=true" }));
	}

	@ParameterizedTest(name = "{0}: absent succeeds when off, fails cleanly when on")
	@MethodSource("optionalModuleMatrix")
	void missingOptionalModuleSucceedsWhenDisabledAndFailsCleanlyWhenEnabled(String module, String markerClass,
			String[] enableProps) {
		FilteredClassLoader filtered = new FilteredClassLoader(name -> markerClass.equals(name));

		// Disabled -> starts cleanly
		this.runner.withClassLoader(filtered)
			.run(context -> assertNull(context.getStartupFailure(),
					() -> "disabled feature must start without " + module));

		// Enabled -> fails fast with actionable message, never NoClassDefFoundError
		this.runner.withClassLoader(filtered).withPropertyValues(enableProps).run(context -> {
			assertNotNull(context.getStartupFailure());
			SudarshanConfigurationException configEx = findCause(context.getStartupFailure(),
					SudarshanConfigurationException.class);
			assertNotNull(configEx, () -> "expected SudarshanConfigurationException for missing " + module);
			assertTrue(configEx.getMessages().stream().anyMatch(m -> m.contains(module) && m.contains(markerClass)),
					() -> "unexpected messages: " + configEx.getMessages());
			assertNoClassDefFoundLeak(context.getStartupFailure());
		});
	}

	@Test
	void basicPresetRegistersZeroOptionalFeatureBeans() {
		this.runner.run(context -> {
			assertNull(context.getStartupFailure());
			for (Class<?> type : List.of(RbacAuthorizationContributor.class, GroupAuthorizationContributor.class,
					PermissionAuthorizationContributor.class, AbacAuthorizationContributor.class, PolicyManager.class,
					OpaPolicyClient.class, TenantResolver.class, AuditStore.class, MfaPolicyEvaluator.class,
					KeycloakSsoService.class, IdentityProviderRegistry.class, SecurityMetrics.class,
					SecurityTracer.class)) {
				assertTrue(context.getBeansOfType(type).isEmpty(),
						() -> "Basic preset must not register " + type.getSimpleName());
			}
		});
	}

	static Stream<Arguments> invalidCombinationMatrix() {
		return Stream.of(
				Arguments.of(new String[] { "enterprise.security.enabled=false" },
						ValidationMessages.FRAMEWORK_ENABLED_LOCKED),
				Arguments.of(new String[] { "enterprise.security.authorization.rbac.enabled=true" },
						ValidationMessages.RBAC_REQUIRES_AUTHORIZATION),
				Arguments.of(new String[] { "enterprise.security.authorization.abac.enabled=true" },
						ValidationMessages.ABAC_REQUIRES_AUTHORIZATION),
				Arguments.of(new String[] { "enterprise.security.multitenancy.enabled=true" },
						ValidationMessages.MULTITENANCY_STRATEGY_REQUIRED),
				Arguments.of(
						new String[] { "enterprise.security.multitenancy.enabled=true",
								"enterprise.security.multitenancy.strategy=token-claims",
								"enterprise.security.multitenancy.claim-name=tenant_id",
								"enterprise.security.multitenancy.enforce-isolation=false" },
						ValidationMessages.MULTITENANCY_ISOLATION_ENFORCEMENT_LOCKED),
				Arguments.of(new String[] { "enterprise.security.policy.enabled=true" },
						ValidationMessages.POLICY_STORAGE_REQUIRED),
				Arguments.of(new String[] { "enterprise.security.policy.enabled=true",
						"enterprise.security.policy.storage=custom", "enterprise.security.policy.provider=opa" },
						ValidationMessages.POLICY_PROVIDER_OPA_REQUIRES_INTEGRATION),
				Arguments.of(
						new String[] { "enterprise.security.policy.enabled=true",
								"enterprise.security.policy.storage=jpa" },
						ValidationMessages.POLICY_JPA_STORAGE_REQUIRES_DATASOURCE),
				Arguments.of(new String[] { "enterprise.security.audit.persistent=true" },
						ValidationMessages.AUDIT_PERSISTENT_REQUIRES_AUDIT_ENABLED),
				Arguments.of(new String[] { "enterprise.security.audit.async=true" },
						ValidationMessages.AUDIT_ASYNC_REQUIRES_AUDIT_ENABLED),
				Arguments.of(new String[] { "enterprise.security.identity-management.enabled=true" },
						ValidationMessages.KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED),
				Arguments.of(new String[] { "enterprise.security.integrations.opa.enabled=true" },
						ValidationMessages.OPA_BASE_URL_REQUIRED),
				Arguments.of(new String[] { "enterprise.security.integrations.redis.enabled=true" },
						ValidationMessages.REDIS_URL_REQUIRED),
				Arguments.of(
						new String[] { "enterprise.security.cors.allowed-origins[0]=*",
								"enterprise.security.cors.allow-credentials=true" },
						ValidationMessages.CORS_ORIGINS_INVALID),
				Arguments.of(new String[] { "enterprise.security.api.public-paths[0]=/**" },
						ValidationMessages.API_PUBLIC_PATHS_INVALID));
	}

	@ParameterizedTest(name = "rejects invalid config: {1}")
	@MethodSource("invalidCombinationMatrix")
	void invalidCombinationsFailWithDocumentedSanitizedMessages(String[] props, String expectedMessage) {
		this.runner.withPropertyValues(props).run(context -> {
			assertNotNull(context.getStartupFailure());
			SudarshanConfigurationException configEx = findCause(context.getStartupFailure(),
					SudarshanConfigurationException.class);
			assertNotNull(configEx,
					() -> "expected SudarshanConfigurationException, got: " + context.getStartupFailure());
			assertTrue(configEx.getMessages().contains(expectedMessage),
					() -> "expected '" + expectedMessage + "' in " + configEx.getMessages());
		});
	}

	@Test
	void enterprisePresetWithExplicitOverridesDisablesOptionalFeaturesCleanly() {
		this.runner
			.withPropertyValues("enterprise.security.preset=enterprise",
					"enterprise.security.multitenancy.enabled=false", "enterprise.security.policy.enabled=false",
					"enterprise.security.integrations.opa.enabled=false",
					"enterprise.security.integrations.redis.enabled=false",
					"enterprise.security.identity-management.enabled=false",
					"enterprise.security.audit.persistent=false", "enterprise.security.audit.async=false")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertFalse(context.getBeansOfType(AbacAuthorizationContributor.class).isEmpty());
				assertTrue(context.getBeansOfType(TenantResolver.class).isEmpty());
				assertTrue(context.getBeansOfType(PolicyManager.class).isEmpty());
				assertTrue(context.getBeansOfType(OpaPolicyClient.class).isEmpty());
			});
	}

	private static <T extends Throwable> T findCause(Throwable failure, Class<T> type) {
		Set<Throwable> seen = new HashSet<>();
		for (Throwable current = failure; current != null && seen.add(current); current = current.getCause()) {
			if (type.isInstance(current)) {
				return type.cast(current);
			}
		}
		return null;
	}

	private static void assertNoClassDefFoundLeak(Throwable failure) {
		Set<Throwable> seen = new HashSet<>();
		for (Throwable current = failure; current != null && seen.add(current); current = current.getCause()) {
			assertFalse(current instanceof NoClassDefFoundError, "must not leak NoClassDefFoundError");
		}
	}

}
