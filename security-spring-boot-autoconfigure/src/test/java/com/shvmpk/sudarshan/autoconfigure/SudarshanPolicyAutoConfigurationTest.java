package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.policy.cache.CachingPolicyEngine;
import com.shvmpk.sudarshan.policy.DefaultPolicyEngine;
import com.shvmpk.sudarshan.policy.InMemoryPolicyStorage;
import com.shvmpk.sudarshan.policy.PolicyAttributeCondition;
import com.shvmpk.sudarshan.policy.PolicyAttributes;
import com.shvmpk.sudarshan.policy.PolicyAuthorizationContributor;
import com.shvmpk.sudarshan.policy.PolicyManager;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.shvmpk.sudarshan.policy.PolicyRule;
import com.shvmpk.sudarshan.policy.PolicySpecification;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies conditional policy bean registration, storage and internal engine wiring,
 * custom engine override, configurable clock injection, lifecycle effects on live
 * decisions, deny-by-default composition, and startup validation.
 */
class SudarshanPolicyAutoConfigurationTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void policyBeansAreAbsentWhenPolicyIsDisabled() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(PolicyManager.class).isEmpty());
			assertTrue(context.getBeansOfType(PolicyEngine.class).isEmpty());
			assertTrue(context.getBeansOfType(PolicyStorage.class).isEmpty());
			assertTrue(context.getBeansOfType(PolicyAuthorizationContributor.class).isEmpty());
			assertFalse(context.containsBean("policyManager"));
			assertFalse(context.containsBean("policyEngine"));
			assertFalse(context.containsBean("policyAuthorizationContributor"));
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
		});
	}

	@Test
	void missingStorageFailsStartupWithConfiguredValidationMessage() {
		this.contextRunner.withPropertyValues("enterprise.security.policy.enabled=true").run(context -> {
			assertNotNull(context.getStartupFailure());
			SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
					SudarshanConfigurationException.class);
			assertNotNull(cause);
			assertTrue(cause.getMessages().contains(ValidationMessages.POLICY_STORAGE_REQUIRED),
					() -> "unexpected messages: " + cause.getMessages());
		});
	}

	@Test
	void missingPolicyModuleFailsStartupWithoutClassLoadingError() {
		this.contextRunner
			.withClassLoader(new FilteredClassLoader(name -> "com.shvmpk.sudarshan.policy.PolicyModule".equals(name)))
			.withUserConfiguration(CustomStorageConfiguration.class)
			.withPropertyValues("enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				String expected = ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
					.replace("{feature}", "policy management")
					.replace("{property}", "enterprise.security.policy.enabled")
					.replace("{module}", "security-policy")
					.replace("{className}", "com.shvmpk.sudarshan.policy.PolicyModule");
				assertTrue(cause.getMessages().contains(expected), () -> "unexpected messages: " + cause.getMessages());
				Set<Throwable> seen = new HashSet<>();
				for (Throwable current = context.getStartupFailure(); current != null
						&& seen.add(current); current = current.getCause()) {
					assertFalse(current instanceof NoClassDefFoundError,
							"missing optional classes must not trigger NoClassDefFoundError");
					assertFalse(current.getClass().getName().contains("NoClassDefFoundError"));
				}
			});
	}

	@Test
	void enabledPolicyWiresInternalEngineLifecycleAndDenyByDefault() {
		this.contextRunner.withUserConfiguration(CustomStorageConfiguration.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom")
			.run(context -> {
				assertNull(context.getStartupFailure());
				PolicyManager manager = context.getBean(PolicyManager.class);
				CachingPolicyEngine engine = assertInstanceOf(CachingPolicyEngine.class,
						context.getBean(PolicyEngine.class));
				PolicyAuthorizationContributor contributor = context.getBean(PolicyAuthorizationContributor.class);
				assertTrue(context.containsBean("policyManager"));
				assertTrue(context.containsBean("policyEngine"));
				assertTrue(context.containsBean("policyAuthorizationContributor"));
				assertSame(engine, context.getBean("policyEngine"));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(contributor), coordinator.contributors());

				AuthorizationRequest request = request();
				AuthorizationDecision noPolicy = coordinator.authorize(request);
				assertTrue(noPolicy.isDenied());
				assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noPolicy.reasonCodes());

				PolicyVersion first = manager.create(definition("allow-report", PolicyEffect.ALLOW, NOW));
				assertEquals(1L, first.version());
				assertTrue(first.active());
				AuthorizationDecision allowed = coordinator.authorize(request);
				assertTrue(allowed.isAllowed(), allowed::toString);
				assertEquals(List.of(PolicyReasonCodes.POLICY_ALLOWED), allowed.reasonCodes());

				long epochAfterCreate = engine.currentEpoch();
				PolicyVersion second = manager.update(definition("allow-report", PolicyEffect.DENY, NOW));
				assertEquals(2L, second.version());
				assertFalse(second.active());
				assertTrue(engine.currentEpoch() > epochAfterCreate);
				assertTrue(coordinator.authorize(request).isAllowed());

				PolicyVersion activated = manager.activate("allow-report", 2);
				assertEquals(2L, activated.version());
				AuthorizationDecision denied = coordinator.authorize(request);
				assertTrue(denied.isDenied());
				assertEquals(List.of(PolicyReasonCodes.POLICY_DENIED), denied.reasonCodes());

				PolicyVersion rolledBack = manager.rollback("allow-report", 1);
				assertEquals(1L, rolledBack.version());
				assertTrue(coordinator.authorize(request).isAllowed());

				assertTrue(manager.deactivate("allow-report"));
				AuthorizationDecision deactivated = coordinator.authorize(request);
				assertTrue(deactivated.isDenied());
				assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), deactivated.reasonCodes());

				assertTrue(manager.delete("allow-report"));
				assertTrue(manager.history("allow-report").isEmpty());
			});
	}

	@Test
	void customEngineOverridesInternalDefaultBean() {
		this.contextRunner.withUserConfiguration(CustomStorageAndEngineConfiguration.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom")
			.run(context -> {
				assertNull(context.getStartupFailure());
				PolicyEngine engine = context.getBean(PolicyEngine.class);
				assertSame(context.getBean("customPolicyEngine"), engine);
				assertFalse(context.containsBean("policyEngine"));
				assertEquals(1, context.getBeansOfType(PolicyEngine.class).size());

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				AuthorizationDecision decision = coordinator.authorize(request());
				assertTrue(decision.isAllowed());
				assertEquals(List.of("CUSTOM_ENGINE_ALLOW"), decision.reasonCodes());
			});
	}

	@Test
	void customProviderUsesCustomEngineAndFailsWhenEngineBeanIsMissing() {
		this.contextRunner.withUserConfiguration(CustomStorageAndEngineConfiguration.class)
			.withPropertyValues("enterprise.security.authorization.enabled=true",
					"enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom",
					"enterprise.security.policy.provider=custom")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean("customPolicyEngine"), context.getBean(PolicyEngine.class));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of("CUSTOM_ENGINE_ALLOW"), coordinator.authorize(request()).reasonCodes());
			});

		this.contextRunner.withUserConfiguration(CustomStorageConfiguration.class)
			.withPropertyValues("enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom",
					"enterprise.security.policy.provider=custom")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages().contains(ValidationMessages.POLICY_CUSTOM_REQUIRES_ENGINE),
						() -> "unexpected messages: " + cause.getMessages());
			});
	}

	@Test
	void policyPropertiesBindConfiguredProviderAndStorage() {
		this.contextRunner.withUserConfiguration(CustomStorageAndEngineConfiguration.class)
			.withPropertyValues("enterprise.security.policy.enabled=true", "enterprise.security.policy.storage=custom",
					"enterprise.security.policy.provider=custom")
			.run(context -> {
				assertNull(context.getStartupFailure());
				PolicyProperties properties = context.getBean(PolicyProperties.class);
				assertTrue(properties.isEnabled());
				assertEquals(PolicyProperties.PolicyProvider.CUSTOM, properties.getProvider());
				assertEquals(PolicyProperties.PolicyStorageType.CUSTOM, properties.getStorage());
			});
	}

	private static PolicyDefinition definition(String policyId, PolicyEffect effect, Instant now) {
		PolicyRule rule = PolicyRule.builder()
			.permission("report:read")
			.condition(PolicyAttributeCondition.equals(PolicyAttributes.TIME_NOW, now))
			.build();
		return new PolicyDefinition(policyId, "Policy " + policyId, PolicyScope.global(), 0, effect,
				PolicySpecification.of(List.of(rule)).toMap());
	}

	private static AuthorizationRequest request() {
		return AuthorizationRequest
			.builder(AuthenticationContext.of("alice"), Resource.of("report", "report-1"), Action.of("READ"))
			.requiredPermissions(List.of(Permission.of("report:read")))
			.build();
	}

	private static String[] baseKeycloakProperties() {
		return new String[] { "enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm" };
	}

	private static ApplicationContextInitializer<ConfigurableApplicationContext> applyPresetDefaults() {
		return context -> new PresetDefaultsEnvironmentPostProcessor().postProcessEnvironment(context.getEnvironment(),
				new SpringApplication());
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

	@Configuration(proxyBeanMethods = false)
	static class CustomStorageConfiguration {

		@Bean
		Clock testClock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		PolicyStorage customPolicyStorage(Clock testClock) {
			return new InMemoryPolicyStorage(testClock);
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomStorageAndEngineConfiguration {

		@Bean
		Clock testClock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		PolicyStorage customPolicyStorage(Clock testClock) {
			return new InMemoryPolicyStorage(testClock);
		}

		@Bean
		PolicyEngine customPolicyEngine() {
			return request -> AuthorizationDecision.allow("CUSTOM_ENGINE_ALLOW");
		}

	}

}
