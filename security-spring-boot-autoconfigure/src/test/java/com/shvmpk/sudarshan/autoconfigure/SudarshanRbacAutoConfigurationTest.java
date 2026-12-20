package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.authorization.KeycloakRoleGrantExtractor;
import com.shvmpk.sudarshan.autoconfigure.authorization.RbacEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.RoleAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.core.authorization.Action;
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
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies conditional RBAC bean registration, trusted role-source
 * combination, Keycloak provenance wiring, and application overrides.
 */
class SudarshanRbacAutoConfigurationTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void rbacBeansAreAbsentWhenRbacIsDisabled() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(RoleMappingRegistry.class).isEmpty());
			assertTrue(context.getBeansOfType(RbacAuthorizationContributor.class).isEmpty());
			assertTrue(context.getBeansOfType(RoleAuthorizationGuard.class).isEmpty());
			assertTrue(context.getBeansOfType(KeycloakRoleGrantExtractor.class).isEmpty());
			assertTrue(context.getBeansOfType(RbacEndpointAuthorizationCustomizer.class).isEmpty());
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
		});
	}

	@Test
	void enabledRbacRegistersSupportedBeansAndConfiguredClientProvenance() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true",
				"enterprise.security.keycloak.clients[0].realm=partner-realm",
				"enterprise.security.keycloak.clients[0].client-id=partner-api",
				"enterprise.security.keycloak.clients[0].issuer-uri=https://keycloak.example.test/realms/partner-realm")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertInstanceOf(DefaultRoleMappingRegistry.class,
						context.getBean(RoleMappingRegistry.class));
				RbacAuthorizationContributor contributor = context.getBean(RbacAuthorizationContributor.class);
				assertInstanceOf(RoleAuthorizationGuard.class, context.getBean(RoleAuthorizationGuard.class));
				KeycloakRoleGrantExtractor extractor = context.getBean(KeycloakRoleGrantExtractor.class);
				RbacEndpointAuthorizationCustomizer customizer = context.getBean(
						RbacEndpointAuthorizationCustomizer.class);
				assertEquals(0, customizer.getOrder());

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(contributor), coordinator.contributors());

				AuthenticationContext principal = AuthenticationContext.builder("alice")
					.role("CUSTOMER_ADMIN")
					.role("PARTNER_READER")
					.role("UNMAPPED")
					.build();
				Jwt jwt = Jwt.withTokenValue("token")
					.header("alg", "RS256")
					.subject("alice")
					.claim("resource_access", Map.of(
							"customer-api", Map.of("roles", List.of("CUSTOMER_ADMIN")),
							"partner-api", Map.of("roles", List.of("PARTNER_READER"))))
					.build();
				assertEquals(Set.of(RoleGrant.client("customer-api", "CUSTOMER_ADMIN"),
						RoleGrant.client("partner-api", "PARTNER_READER"), RoleGrant.configured("UNMAPPED")),
						extractor.resolve(principal, jwt));

				RoleMappingRegistry registry = context.getBean(RoleMappingRegistry.class);
				registry.addHierarchy(Role.configured("CUSTOMER_ADMIN"), Role.configured("CUSTOMER_VIEWER"));
				registry.mapPermission(Role.configured("CUSTOMER_VIEWER"), Permission.of("REPORT_READ"));
				AuthorizationDecision decision = coordinator.authorize(AuthorizationRequest.builder(
						AuthenticationContext.builder("consumer").role("CUSTOMER_ADMIN").build(),
						Resource.of("report"), Action.of("READ"))
					.requiredPermission(Permission.of("REPORT_READ"))
					.build());
				assertTrue(decision.isAllowed());
			});
	}

	@Test
	void configuredRoleGrantSourcesAreCombinedWithDefaultSource() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true")
			.withUserConfiguration(CustomRoleGrantSourceConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				RoleMappingRegistry registry = context.getBean(RoleMappingRegistry.class);
				registry.mapPermission(Role.client("customer-api", "AUDITOR"), Permission.of("AUDIT_READ"));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				AuthorizationDecision decision = coordinator.authorize(AuthorizationRequest.builder(
						AuthenticationContext.of("service-1"), Resource.of("audit"), Action.of("READ"))
					.requiredPermission(Permission.of("AUDIT_READ"))
					.build());
				assertTrue(decision.isAllowed());
			});
	}

	@Test
	void applicationBeansReplaceFrameworkRbacDefaults() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true")
			.withUserConfiguration(CustomRbacBeansConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean("customRoleMappingRegistry"),
						context.getBean(RoleMappingRegistry.class));
				assertSame(context.getBean("customRbacAuthorizationContributor"),
						context.getBean(RbacAuthorizationContributor.class));
				assertSame(context.getBean("customRoleAuthorizationGuard"),
						context.getBean(RoleAuthorizationGuard.class));
				assertSame(context.getBean("customKeycloakRoleGrantExtractor"),
						context.getBean(KeycloakRoleGrantExtractor.class));
				assertSame(context.getBean("customRbacEndpointAuthorizationCustomizer"),
						context.getBean(RbacEndpointAuthorizationCustomizer.class));
				assertFalse(context.containsBean("roleMappingRegistry"));
				assertFalse(context.containsBean("rbacAuthorizationContributor"));
				assertFalse(context.containsBean("roleAuthorizationGuard"));
				assertFalse(context.containsBean("keycloakRoleGrantExtractor"));
				assertFalse(context.containsBean("rbacEndpointAuthorizationCustomizer"));
			});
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
	static class CustomRoleGrantSourceConfiguration {

		@Bean
		RoleGrantSource customRoleGrantSource() {
			return request -> List.of(RoleGrant.client("customer-api", "AUDITOR"));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomRbacBeansConfiguration {

		@Bean
		RoleMappingRegistry customRoleMappingRegistry() {
			return new DefaultRoleMappingRegistry();
		}

		@Bean
		RbacAuthorizationContributor customRbacAuthorizationContributor(RoleMappingRegistry registry) {
			return new RbacAuthorizationContributor(registry);
		}

		@Bean
		RoleAuthorizationGuard customRoleAuthorizationGuard(AuthorizationCoordinator coordinator) {
			return new RoleAuthorizationGuard(coordinator);
		}

		@Bean
		KeycloakRoleGrantExtractor customKeycloakRoleGrantExtractor() {
			return new KeycloakRoleGrantExtractor(List.of("custom-client"));
		}

		@Bean
		RbacEndpointAuthorizationCustomizer customRbacEndpointAuthorizationCustomizer(
				AuthorizationCoordinator coordinator, KeycloakRoleGrantExtractor extractor) {
			return new RbacEndpointAuthorizationCustomizer(coordinator, extractor, List.of());
		}

	}

}
