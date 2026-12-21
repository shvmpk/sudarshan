package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionMapping;
import com.shvmpk.sudarshan.authorization.groups.GroupRoleMapping;
import com.shvmpk.sudarshan.authorization.permissions.DefaultPermissionRegistry;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.permissions.PermissionDefinition;
import com.shvmpk.sudarshan.authorization.permissions.PermissionReasonCodes;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionMapping;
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
 * Verifies conditional permission-management bean registration, custom
 * permission evaluation, unknown-permission denial, composition with RBAC and
 * groups, tenant/application scoping, and application overrides.
 */
class SudarshanPermissionsAutoConfigurationTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void permissionBeansAreAbsentWhenPermissionsAreDisabled() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(PermissionRegistry.class).isEmpty());
			assertTrue(context.getBeansOfType(PermissionAuthorizationContributor.class).isEmpty());
			assertTrue(context.getBeansOfType(PermissionAuthorizationGuard.class).isEmpty());
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
		});
	}

	@Test
	void enabledPermissionsRegisterBeansAndEvaluateCustomPermissions() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true")
			.withUserConfiguration(CustomPermissionGrantSourceConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertInstanceOf(DefaultPermissionRegistry.class,
						context.getBean(PermissionRegistry.class));
				PermissionAuthorizationContributor contributor = context
					.getBean(PermissionAuthorizationContributor.class);
				PermissionAuthorizationGuard guard = context.getBean(PermissionAuthorizationGuard.class);
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(contributor), coordinator.contributors());

				PermissionRegistry registry = context.getBean(PermissionRegistry.class);
				Resource invoice = Resource.of("invoice");
				Action approve = Action.of("APPROVE");
				Permission invoiceApprove = Permission.of("INVOICE_APPROVE");
				Permission unknown = Permission.of("UNKNOWN_INVOICE_PERMISSION");
				registry.define(PermissionDefinition.of(invoiceApprove, invoice, approve));
				AuthenticationContext principal = AuthenticationContext.builder("alice").build();

				AuthorizationDecision allowed = guard.authorize(principal, invoice, approve,
						List.of(invoiceApprove));
				assertTrue(allowed.isAllowed());
				assertEquals(List.of(PermissionReasonCodes.PERMISSION_REQUIREMENT_SATISFIED),
						allowed.reasonCodes());

				AuthorizationDecision unknownDecision = guard.authorize(principal, invoice, approve,
						List.of(unknown));
				assertTrue(unknownDecision.isDenied());
				assertEquals(List.of(PermissionReasonCodes.PERMISSION_UNKNOWN),
						unknownDecision.reasonCodes());

				registry.define(PermissionDefinition.of(invoiceApprove, Resource.of("report"), Action.of("READ")));
				AuthorizationDecision overridden = guard.authorize(principal, invoice, approve,
						List.of(invoiceApprove));
				assertTrue(overridden.isDenied());
				assertEquals(List.of(PermissionReasonCodes.PERMISSION_NOT_APPLICABLE),
						overridden.reasonCodes());

				registry.remove(PermissionDefinition.of(invoiceApprove, Resource.of("report"),
						Action.of("READ")));
				AuthorizationDecision removed = guard.authorize(principal, invoice, approve,
						List.of(invoiceApprove));
				assertTrue(removed.isDenied());
				assertEquals(List.of(PermissionReasonCodes.PERMISSION_UNKNOWN), removed.reasonCodes());
			});
	}

	@Test
	void permissionEvaluationComposesWithRbacAndGroupsAndScopesMappings() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true",
				"enterprise.security.authorization.groups.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				PermissionRegistry permissions = context.getBean(PermissionRegistry.class);
				RoleMappingRegistry roles = context.getBean(RoleMappingRegistry.class);
				GroupMappingRegistry groups = context.getBean(GroupMappingRegistry.class);
				assertInstanceOf(DefaultRoleMappingRegistry.class, roles);
				assertInstanceOf(DefaultGroupMappingRegistry.class, groups);
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(3, coordinator.contributors().size());
				assertTrue(coordinator.contributors().stream()
					.anyMatch(RbacAuthorizationContributor.class::isInstance));
				assertTrue(coordinator.contributors().stream()
					.anyMatch(GroupAuthorizationContributor.class::isInstance));
				assertTrue(coordinator.contributors().stream()
					.anyMatch(PermissionAuthorizationContributor.class::isInstance));
				PermissionAuthorizationGuard guard = context.getBean(PermissionAuthorizationGuard.class);

				Resource report = Resource.of("report");
				Action read = Action.of("READ");
				Action export = Action.of("EXPORT");
				Action approve = Action.of("APPROVE");
				Permission roleRead = Permission.of("ROLE_REPORT_READ");
				Permission groupExport = Permission.of("GROUP_REPORT_EXPORT");
				Permission appApprove = Permission.of("APP_REPORT_APPROVE");
				Permission editorApprove = Permission.of("EDITOR_REPORT_APPROVE");
				Permission unknown = Permission.of("UNKNOWN_REPORT_ACTION");
				permissions.define(PermissionDefinition.of(roleRead, report, read));
				permissions.define(PermissionDefinition.of(groupExport, report, export));
				permissions.define(PermissionDefinition.of(appApprove, report, approve));
				permissions.define(PermissionDefinition.of(editorApprove, report, approve));

				Role analyst = Role.configured("ANALYST");
				Role editor = Role.configured("EDITOR");
				Group finance = Group.of("FINANCE");
				roles.mapPermission(analyst, roleRead);
				roles.mapPermission(RolePermissionMapping.ofApplication(analyst, appApprove, "billing-app"));
				roles.mapPermission(editor, editorApprove);
				groups.mapPermission(finance, groupExport);
				groups.mapRole(GroupRoleMapping.of(finance, editor));

				AuthenticationContext principal = AuthenticationContext.builder("alice")
					.role("ANALYST")
					.group("FINANCE")
					.build();

				assertTrue(guard.authorize(principal, report, read, List.of(roleRead)).isAllowed());
				assertTrue(guard.authorize(principal, report, export, List.of(groupExport)).isAllowed());
				assertTrue(guard.authorize(principal, report, approve, "billing-app", List.of(appApprove))
					.isAllowed());
				assertTrue(guard.authorize(principal, report, approve, "other-app", List.of(appApprove))
					.isDenied());
				assertTrue(guard.authorize(principal, report, approve, List.of(editorApprove)).isAllowed());

				AuthorizationRequest unknownRequest = AuthorizationRequest
					.builder(principal, report, read)
					.requiredPermission(unknown)
					.build();
				AuthorizationDecision unknownDecision = coordinator.authorize(unknownRequest);
				assertTrue(unknownDecision.isDenied());
				assertTrue(unknownDecision.reasonCodes().contains(PermissionReasonCodes.PERMISSION_UNKNOWN));

				roles.unmapPermission(RolePermissionMapping.of(analyst, roleRead));
				assertTrue(guard.authorize(principal, report, read, List.of(roleRead)).isDenied());
				groups.unmapPermission(GroupPermissionMapping.of(finance, groupExport));
				assertTrue(guard.authorize(principal, report, export, List.of(groupExport)).isDenied());
			});
	}

	@Test
	void combinesMultipleCustomPermissionGrantSources() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true")
			.withUserConfiguration(MultiplePermissionGrantSourcesConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				PermissionRegistry registry = context.getBean(PermissionRegistry.class);
				PermissionAuthorizationGuard guard = context.getBean(PermissionAuthorizationGuard.class);
				Resource invoice = Resource.of("invoice");
				Action read = Action.of("READ");
				Action approve = Action.of("APPROVE");
				Permission invoiceRead = Permission.of("INVOICE_READ");
				Permission invoiceApprove = Permission.of("INVOICE_APPROVE");
				registry.define(PermissionDefinition.of(invoiceRead, invoice, read));
				registry.define(PermissionDefinition.of(invoiceApprove, invoice, approve));
				AuthenticationContext principal = AuthenticationContext.of("alice");

				assertTrue(guard.authorize(principal, invoice, read, List.of(invoiceRead)).isAllowed());
				assertTrue(guard.authorize(principal, invoice, approve, List.of(invoiceApprove)).isAllowed());
			});
	}

	@Test
	void applicationBeansReplaceFrameworkPermissionDefaults() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true")
			.withUserConfiguration(CustomPermissionsBeansConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(context.getBean("customPermissionRegistry"),
						context.getBean(PermissionRegistry.class));
				assertSame(context.getBean("customPermissionAuthorizationContributor"),
						context.getBean(PermissionAuthorizationContributor.class));
				assertSame(context.getBean("customPermissionAuthorizationGuard"),
						context.getBean(PermissionAuthorizationGuard.class));
				assertFalse(context.containsBean("permissionRegistry"));
				assertFalse(context.containsBean("permissionAuthorizationContributor"));
				assertFalse(context.containsBean("permissionAuthorizationGuard"));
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
	static class CustomPermissionGrantSourceConfiguration {

		@Bean
		PermissionGrantSource customPermissionGrantSource() {
			return request -> List.of(Permission.of("INVOICE_APPROVE"));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class MultiplePermissionGrantSourcesConfiguration {

		@Bean
		PermissionGrantSource readPermissionGrantSource() {
			return request -> List.of(Permission.of("INVOICE_READ"));
		}

		@Bean
		PermissionGrantSource approvePermissionGrantSource() {
			return request -> List.of(Permission.of("INVOICE_APPROVE"));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomPermissionsBeansConfiguration {

		@Bean
		PermissionRegistry customPermissionRegistry() {
			return new DefaultPermissionRegistry();
		}

		@Bean
		PermissionAuthorizationContributor customPermissionAuthorizationContributor(PermissionRegistry registry) {
			return new PermissionAuthorizationContributor(registry);
		}

		@Bean
		PermissionAuthorizationGuard customPermissionAuthorizationGuard(AuthorizationCoordinator coordinator) {
			return new PermissionAuthorizationGuard(coordinator);
		}

	}

}
