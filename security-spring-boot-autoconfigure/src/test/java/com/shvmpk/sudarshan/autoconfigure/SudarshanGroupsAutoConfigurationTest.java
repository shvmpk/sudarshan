package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.authorization.GroupEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupMembership;
import com.shvmpk.sudarshan.authorization.groups.GroupMembershipSource;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionGrantSource;
import com.shvmpk.sudarshan.authorization.groups.GroupRequirement;
import com.shvmpk.sudarshan.authorization.groups.GroupRoleGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies conditional group-authorization bean registration, trusted
 * membership-source combination, group mapping evaluation, independence from
 * RBAC, composition with RBAC, and application overrides.
 */
class SudarshanGroupsAutoConfigurationTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void groupBeansAreAbsentWhenGroupsAreDisabled() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(GroupMappingRegistry.class).isEmpty());
			assertTrue(context.getBeansOfType(GroupAuthorizationContributor.class).isEmpty());
			assertTrue(context.getBeansOfType(GroupAuthorizationGuard.class).isEmpty());
			assertTrue(context.getBeansOfType(GroupRoleGrantSource.class).isEmpty());
			assertTrue(context.getBeansOfType(GroupPermissionGrantSource.class).isEmpty());
			assertTrue(context.getBeansOfType(GroupEndpointAuthorizationCustomizer.class).isEmpty());
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
		});
	}

	@Test
	void enabledGroupsRegisterBeansAndEvaluateGroupsRolesAndPermissions() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.groups.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertInstanceOf(DefaultGroupMappingRegistry.class,
						context.getBean(GroupMappingRegistry.class));
				GroupAuthorizationContributor contributor = context.getBean(GroupAuthorizationContributor.class);
				assertInstanceOf(GroupAuthorizationGuard.class, context.getBean(GroupAuthorizationGuard.class));
				assertInstanceOf(GroupRoleGrantSource.class, context.getBean(GroupRoleGrantSource.class));
				assertInstanceOf(GroupPermissionGrantSource.class,
						context.getBean(GroupPermissionGrantSource.class));
				GroupEndpointAuthorizationCustomizer customizer = context
					.getBean(GroupEndpointAuthorizationCustomizer.class);
				assertEquals(1, customizer.getOrder());

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(contributor), coordinator.contributors());

				GroupMappingRegistry registry = context.getBean(GroupMappingRegistry.class);
				Group accounts = Group.of("ACCOUNTS");
				Group finance = Group.of("FINANCE");
				registry.addHierarchy(accounts, finance);
				registry.mapRole(finance, Role.configured("FINANCE_VIEWER"));
				registry.mapPermission(finance, Permission.of("REPORT_READ"));

				AuthenticationContext principal = AuthenticationContext.builder("alice").group("ACCOUNTS").build();
				AuthorizationRequest.Builder request = AuthorizationRequest.builder(principal,
						Resource.of("report"), Action.of("READ"));
				GroupAuthorizationAttributes.requiredGroups(request, List.of(GroupRequirement.group("FINANCE")));
				RbacAuthorizationAttributes.requiredRoles(request,
						List.of(RoleRequirement.configured("FINANCE_VIEWER")));
				request.requiredPermission(Permission.of("REPORT_READ"));
				AuthorizationDecision decision = context.getBean(GroupAuthorizationGuard.class)
					.authorize(request.build(), List.of(GroupRequirement.group("FINANCE")));
				assertTrue(decision.isAllowed());
			});
	}

	@Test
	void groupMappingsComposeWithRbacWhenBothFeaturesAreEnabled() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.groups.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				GroupMappingRegistry groupRegistry = context.getBean(GroupMappingRegistry.class);
				RoleMappingRegistry roleRegistry = context.getBean(RoleMappingRegistry.class);
				Group finance = Group.of("FINANCE");
				Role financeViewer = Role.configured("FINANCE_VIEWER");
				groupRegistry.mapRole(finance, financeViewer);
				groupRegistry.mapPermission(finance, Permission.of("GROUP_REPORT_EXPORT"));
				roleRegistry.mapPermission(financeViewer, Permission.of("ROLE_REPORT_READ"));

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(2, coordinator.contributors().size());
				AuthenticationContext principal = AuthenticationContext.builder("alice").group("FINANCE").build();

				assertTrue(coordinator.authorize(permissionRequest(principal, "GROUP_REPORT_EXPORT")).isAllowed());
				assertTrue(coordinator.authorize(permissionRequest(principal, "ROLE_REPORT_READ")).isAllowed());
				assertTrue(coordinator.authorize(permissionRequest(
						AuthenticationContext.of("service-1"), "ROLE_REPORT_READ")).isDenied());
			});
	}

	@Test
	void configuredGroupMembershipSourcesAreCombinedWithDefaultSource() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.groups.enabled=true")
			.withUserConfiguration(CustomGroupMembershipSourceConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				GroupMappingRegistry registry = context.getBean(GroupMappingRegistry.class);
				registry.mapPermission(Group.of("AUDITOR"), Permission.of("AUDIT_READ"));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertTrue(coordinator.authorize(permissionRequest(
						AuthenticationContext.of("service-1"), "AUDIT_READ")).isAllowed());
			});
	}

	@Test
	void applicationBeansReplaceFrameworkGroupDefaults() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.groups.enabled=true")
			.withUserConfiguration(CustomGroupsBeansConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean("customGroupMappingRegistry"),
						context.getBean(GroupMappingRegistry.class));
				assertSame(context.getBean("customGroupAuthorizationContributor"),
						context.getBean(GroupAuthorizationContributor.class));
				assertSame(context.getBean("customGroupAuthorizationGuard"),
						context.getBean(GroupAuthorizationGuard.class));
				assertSame(context.getBean("customGroupRoleGrantSource"),
						context.getBean(GroupRoleGrantSource.class));
				assertSame(context.getBean("customGroupPermissionGrantSource"),
						context.getBean(GroupPermissionGrantSource.class));
				assertSame(context.getBean("customGroupEndpointAuthorizationCustomizer"),
						context.getBean(GroupEndpointAuthorizationCustomizer.class));
				assertFalse(context.containsBean("groupMappingRegistry"));
				assertFalse(context.containsBean("groupAuthorizationContributor"));
				assertFalse(context.containsBean("groupAuthorizationGuard"));
				assertFalse(context.containsBean("groupRoleGrantSource"));
				assertFalse(context.containsBean("groupPermissionGrantSource"));
				assertFalse(context.containsBean("groupEndpointAuthorizationCustomizer"));
			});
	}

	private static AuthorizationRequest permissionRequest(AuthenticationContext principal, String permission) {
		return AuthorizationRequest.builder(principal, Resource.of("report"), Action.of("READ"))
			.requiredPermission(Permission.of(permission))
			.build();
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
	static class CustomGroupMembershipSourceConfiguration {

		@Bean
		GroupMembershipSource customGroupMembershipSource() {
			return request -> List.of(GroupMembership.of("AUDITOR"));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomGroupsBeansConfiguration {

		@Bean
		GroupMappingRegistry customGroupMappingRegistry() {
			return new DefaultGroupMappingRegistry();
		}

		@Bean
		GroupAuthorizationContributor customGroupAuthorizationContributor(GroupMappingRegistry registry) {
			return new GroupAuthorizationContributor(registry);
		}

		@Bean
		GroupAuthorizationGuard customGroupAuthorizationGuard(AuthorizationCoordinator coordinator) {
			return new GroupAuthorizationGuard(coordinator);
		}

		@Bean
		GroupRoleGrantSource customGroupRoleGrantSource(GroupMappingRegistry registry) {
			return new GroupRoleGrantSource(registry);
		}

		@Bean
		GroupPermissionGrantSource customGroupPermissionGrantSource(GroupMappingRegistry registry) {
			return new GroupPermissionGrantSource(registry);
		}

		@Bean
		GroupEndpointAuthorizationCustomizer customGroupEndpointAuthorizationCustomizer(
				AuthorizationCoordinator coordinator) {
			return new GroupEndpointAuthorizationCustomizer(coordinator, List.of());
		}

	}

}
