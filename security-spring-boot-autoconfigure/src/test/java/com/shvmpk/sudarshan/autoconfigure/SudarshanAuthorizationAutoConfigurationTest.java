package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies conditional registration and fail-closed behavior of the central
 * authorization coordinator.
 */
class SudarshanAuthorizationAutoConfigurationTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void coordinatorIsAbsentWhenAuthorizationIsDisabled() {
		this.contextRunner.withUserConfiguration(CustomContributorsConfiguration.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
			assertFalse(context.containsBean("authorizationCoordinator"));
			assertTrue(context.getBeansOfType(AuthorizationCoordinator.class).isEmpty());
			assertEquals(2, context.getBeansOfType(AuthorizationContributor.class).size());
		});
	}

	@Test
	void enabledAuthorizationRegistersDenyByDefaultCoordinatorWithoutContributors() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBean(AuthorizationProperties.class).isEnabled());
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
			assertTrue(context.getBeansOfType(AuthorizationContributor.class).isEmpty());

			AuthorizationDecision decision = coordinator.authorize(
					request(Permission.of("REPORT_READ"), false));

			assertTrue(decision.isDenied());
			assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), decision.reasonCodes());
		});
	}

	@Test
	void coordinatorInvokesRegisteredContributorsAndDeniesWhenAnyRequirementFails() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true")
			.withUserConfiguration(CustomContributorsConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(2, coordinator.contributors().size());

				AuthorizationDecision allowed = coordinator.authorize(
						request(Permission.of("REPORT_READ"), false));
				assertTrue(allowed.isAllowed());
				assertEquals(List.of("PERMISSION_MATCHED"), allowed.reasonCodes());

				AuthorizationDecision denied = coordinator.authorize(
						request(Permission.of("REPORT_READ"), true));
				assertTrue(denied.isDenied());
				assertEquals(List.of("RESOURCE_RESTRICTED"), denied.reasonCodes());

				AuthorizationDecision noExplicitAllow = coordinator.authorize(request(null, false));
				assertTrue(noExplicitAllow.isDenied());
				assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noExplicitAllow.reasonCodes());
			});
	}

	@Test
	void applicationDefinedCoordinatorReplacesFrameworkDefault() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true")
			.withUserConfiguration(CustomCoordinatorConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertEquals(1, context.getBeansOfType(AuthorizationCoordinator.class).size());
				assertSame(context.getBean("customAuthorizationCoordinator"), context.getBean(AuthorizationCoordinator.class));
				assertFalse(context.containsBean("authorizationCoordinator"));

				AuthorizationDecision decision = context.getBean(AuthorizationCoordinator.class)
					.authorize(request(Permission.of("REPORT_READ"), true));
				assertTrue(decision.isAllowed());
				assertEquals(List.of("CUSTOM_COORDINATOR_ALLOW"), decision.reasonCodes());
			});
	}

	private static AuthorizationRequest request(Permission permission, boolean restricted) {
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(
				AuthenticationContext.builder("user-42").role("REPORT_VIEWER").build(),
				Resource.of("report", "annual-2026"), Action.of("READ"));
		if (permission != null) {
			builder.requiredPermission(permission);
		}
		if (restricted) {
			builder.attribute("restricted", true);
		}
		return builder.build();
	}

	private static String[] baseKeycloakProperties() {
		return new String[] {
				"enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm" };
	}

	private static ApplicationContextInitializer<ConfigurableApplicationContext> applyPresetDefaults() {
		return context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication());
	}

	@Configuration(proxyBeanMethods = false)
	static class CustomContributorsConfiguration {

		@Bean
		AuthorizationContributor permissionContributor() {
			return candidate -> candidate.requiredPermissions().contains(Permission.of("REPORT_READ"))
					? AuthorizationDecision.allow("PERMISSION_MATCHED")
					: AuthorizationDecision.abstain("PERMISSION_NOT_APPLICABLE");
		}

		@Bean
		AuthorizationContributor restrictedResourceContributor() {
			return candidate -> Boolean.TRUE.equals(candidate.attributes().get("restricted"))
					? AuthorizationDecision.deny("RESOURCE_RESTRICTED")
					: AuthorizationDecision.abstain("RESTRICTION_NOT_APPLICABLE");
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomCoordinatorConfiguration {

		@Bean
		AuthorizationCoordinator customAuthorizationCoordinator() {
			return candidate -> AuthorizationDecision.allow("CUSTOM_COORDINATOR_ALLOW");
		}

	}

}
