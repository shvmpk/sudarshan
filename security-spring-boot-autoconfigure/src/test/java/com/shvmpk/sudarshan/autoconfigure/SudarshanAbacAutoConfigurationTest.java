package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.abac.AbacAuthorizationContributor;
import com.shvmpk.sudarshan.abac.AbacAuthorizationAttributes;
import com.shvmpk.sudarshan.abac.AbacCondition;
import com.shvmpk.sudarshan.abac.AbacConditionEvaluator;
import com.shvmpk.sudarshan.abac.AbacEnvironment;
import com.shvmpk.sudarshan.abac.AbacEvaluationContext;
import com.shvmpk.sudarshan.abac.AbacReasonCodes;
import com.shvmpk.sudarshan.abac.AbacRequirement;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeCategory;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolver;
import com.shvmpk.sudarshan.abac.attribute.AbacBuiltInAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacResolvedAttributes;
import com.shvmpk.sudarshan.abac.attribute.AbacValueType;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeResolver;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupRequirement;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.PermissionDefinition;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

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
 * Verifies conditional ABAC bean registration, provider/evaluator/ownership
 * wiring, missing-module failure, missing-attribute denial, composition with
 * RBAC/groups/permissions, and application overrides.
 */
class SudarshanAbacAutoConfigurationTest {

	private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void abacBeansAreAbsentWhenAbacIsDisabled() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.enabled=true").run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.getBeansOfType(AbacEnvironment.class).isEmpty());
			assertTrue(context.getBeansOfType(AbacAttributeRegistry.class).isEmpty());
			assertTrue(context.getBeansOfType(AbacAttributeResolver.class).isEmpty());
			assertTrue(context.getBeansOfType(AbacAuthorizationContributor.class).isEmpty());
			assertFalse(context.containsBean("abacEnvironment"));
			assertFalse(context.containsBean("abacAttributeRegistry"));
			assertFalse(context.containsBean("abacAttributeResolver"));
			assertFalse(context.containsBean("abacAuthorizationContributor"));
			DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
					context.getBean(AuthorizationCoordinator.class));
			assertTrue(coordinator.contributors().isEmpty());
		});
	}

	@Test
	void abacRequiresAuthorizationParent() {
		this.contextRunner.withPropertyValues("enterprise.security.authorization.abac.enabled=true").run(context -> {
			assertNotNull(context.getStartupFailure());
			SudarshanConfigurationException failure = findCause(context.getStartupFailure(),
					SudarshanConfigurationException.class);
			assertNotNull(failure);
			assertTrue(failure.getMessages().contains(ValidationMessages.ABAC_REQUIRES_AUTHORIZATION));
		});
	}

	@Test
	void missingAbacModuleFailsStartupWithActionableMessageAndNoClassLoadingError() {
		this.contextRunner
			.withClassLoader(new FilteredClassLoader(
					name -> "com.shvmpk.sudarshan.abac.AbacModule".equals(name)))
			.withPropertyValues(
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.abac.enabled=true")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				String expected = ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
					.replace("{feature}", "ABAC")
					.replace("{property}", "enterprise.security.authorization.abac.enabled")
					.replace("{module}", "security-abac")
					.replace("{className}", "com.shvmpk.sudarshan.abac.AbacModule");
				assertTrue(cause.getMessages().contains(expected),
						() -> "unexpected messages: " + cause.getMessages());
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
	void enabledAbacRegistersFrameworkBeansAndCoordinator() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.abac.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertNotNull(context.getBean(AbacEnvironment.class));
				assertInstanceOf(DefaultAbacAttributeRegistry.class,
						context.getBean(AbacAttributeRegistry.class));
				assertInstanceOf(DefaultAbacAttributeResolver.class,
						context.getBean(AbacAttributeResolver.class));
				AbacAuthorizationContributor contributor = context.getBean(AbacAuthorizationContributor.class);
				assertTrue(context.containsBean("abacEnvironment"));
				assertTrue(context.containsBean("abacAttributeRegistry"));
				assertTrue(context.containsBean("abacAttributeResolver"));
				assertTrue(context.containsBean("abacAuthorizationContributor"));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(contributor), coordinator.contributors());

				AuthorizationDecision noRequirement = coordinator.authorize(
						AuthorizationRequest.of(AuthenticationContext.of("alice"), Resource.of("report"),
								Action.of("READ")));
				assertTrue(noRequirement.isDenied());
				assertEquals(List.of(AuthorizationDecision.NO_EXPLICIT_ALLOW), noRequirement.reasonCodes());
			});
	}

	@Test
	void missingProviderAndMissingAttributeDenyThroughCoordinator() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.abac.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				AbacAttributeRegistry registry = context.getBean(AbacAttributeRegistry.class);
				assertTrue(registry.snapshot().find(AbacBuiltInAttributes.USER_SUBJECT).isPresent());
				registry.map("custom.risk", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "risk");
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				AuthenticationContext principal = AuthenticationContext.builder("alice")
					.attribute("department", "sales")
					.build();

				AuthorizationRequest missingProvider = AbacAuthorizationAttributes.withRequirements(
						AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
								Action.of("READ"))
							.build(),
						List.of(new AbacRequirement(List.of(
								AbacCondition.greaterThan("custom.risk", 5)))));
				AuthorizationDecision missingProviderDecision = coordinator.authorize(missingProvider);
				assertTrue(missingProviderDecision.isDenied());
				assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING),
						missingProviderDecision.reasonCodes());

				AuthorizationRequest unregistered = AbacAuthorizationAttributes.withRequirements(
						AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
								Action.of("READ"))
							.build(),
						List.of(new AbacRequirement(List.of(
								AbacCondition.equals("resource.unregistered", "value")))));
				AuthorizationDecision unregisteredDecision = coordinator.authorize(unregistered);
				assertTrue(unregisteredDecision.isDenied());
				assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING),
						unregisteredDecision.reasonCodes());

				AuthorizationRequest missingOwnership = AbacAuthorizationAttributes.withRequirements(
						AuthorizationRequest.builder(principal, Resource.of("employee-record", "emp-7"),
								Action.of("READ"))
							.build(),
						List.of(new AbacRequirement(List.of(
								AbacCondition.equals(AbacBuiltInAttributes.OWNERSHIP_OWNED, true)))));
				AuthorizationDecision ownershipDecision = coordinator.authorize(missingOwnership);
				assertTrue(ownershipDecision.isDenied());
				assertEquals(List.of(AbacReasonCodes.ATTRIBUTE_MISSING), ownershipDecision.reasonCodes());
			});
	}

	@Test
	void customProvidersEvaluatorsOwnershipEnvironmentAndClockAreWired() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.abac.enabled=true")
			.withUserConfiguration(CustomAbacComponentsConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.containsBean("customAbacEnvironment"));
				assertTrue(context.containsBean("customAttributeProvider"));
				assertTrue(context.containsBean("customOwnershipResolver"));
				assertTrue(context.containsBean("customClock"));
				assertTrue(context.containsBean("customApprovalEvaluator"));
				assertFalse(context.containsBean("abacEnvironment"));
				assertTrue(context.containsBean("abacAttributeRegistry"));
				assertTrue(context.containsBean("abacAttributeResolver"));
				assertTrue(context.containsBean("abacAuthorizationContributor"));
				assertSame(context.getBean("customAbacEnvironment"), context.getBean(AbacEnvironment.class));
				assertSame(context.getBean("customApprovalEvaluator"),
						context.getBean(AbacConditionEvaluator.class));
				AbacAttributeResolver resolver = context.getBean(AbacAttributeResolver.class);
				assertNotNull(resolver);
				AbacAttributeRegistry registry = context.getBean(AbacAttributeRegistry.class);
				registry.map("custom.risk", AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "risk");
				registry.map("environment.region", AbacAttributeCategory.ENVIRONMENT, AbacValueType.STRING,
						"region");
				registry.map("employee.department", AbacAttributeCategory.RESOURCE,
						AbacValueType.STRING, "employee.department");

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				AuthorizationDecision allowed = coordinator.authorize(customRequest("owned-1", "hr-app",
						"employee.department", "sales"));
				assertTrue(allowed.isAllowed(), allowed::toString);
				assertTrue(allowed.reasonCodes().contains(AbacReasonCodes.REQUIREMENT_SATISFIED));

				AuthorizationDecision notOwner = coordinator.authorize(customRequest("other-1", "hr-app",
						"employee.department", "sales"));
				assertTrue(notOwner.isDenied());
				assertTrue(notOwner.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

				AuthorizationDecision noApplication = coordinator.authorize(customRequest("owned-1", null,
						"employee.department", "sales"));
				assertTrue(noApplication.isDenied());
				assertTrue(noApplication.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

				AuthorizationDecision otherDepartment = coordinator.authorize(customRequest("owned-1",
						"hr-app", "employee.department", "engineering"));
				assertTrue(otherDepartment.isDenied());
				assertTrue(otherDepartment.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

				AuthorizationDecision wrongTime = coordinator.authorize(AbacAuthorizationAttributes
					.withRequirements(customRequest("owned-1", "hr-app", "employee.department", "sales"),
							List.of(new AbacRequirement(List.of(
									AbacCondition.after(AbacBuiltInAttributes.TIME_NOW, NOW))))));
				assertTrue(wrongTime.isDenied());
				assertTrue(wrongTime.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));
			});
	}

	@Test
	void applicationBeansReplaceFrameworkAbacDefaults() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.abac.enabled=true")
			.withUserConfiguration(CustomAbacBeansConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.containsBean("customAbacEnvironment"));
				assertTrue(context.containsBean("customAbacAttributeRegistry"));
				assertTrue(context.containsBean("customAbacAttributeResolver"));
				assertTrue(context.containsBean("customAbacAuthorizationContributor"));
				assertFalse(context.containsBean("abacEnvironment"));
				assertFalse(context.containsBean("abacAttributeRegistry"));
				assertFalse(context.containsBean("abacAttributeResolver"));
				assertFalse(context.containsBean("abacAuthorizationContributor"));
				assertSame(context.getBean("customAbacEnvironment"), context.getBean(AbacEnvironment.class));
				assertSame(context.getBean("customAbacAttributeRegistry"),
						context.getBean(AbacAttributeRegistry.class));
				assertSame(context.getBean("customAbacAttributeResolver"),
						context.getBean(AbacAttributeResolver.class));
				assertSame(context.getBean("customAbacAuthorizationContributor"),
						context.getBean(AbacAuthorizationContributor.class));
				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(List.of(context.getBean(AbacAuthorizationContributor.class)),
						coordinator.contributors());
			});
	}

	@Test
	void abacComposesWithRbacGroupsAndPermissions() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true",
				"enterprise.security.authorization.groups.enabled=true",
				"enterprise.security.authorization.abac.enabled=true")
			.run(context -> {
				assertNull(context.getStartupFailure());
				PermissionRegistry permissions = context.getBean(PermissionRegistry.class);
				RoleMappingRegistry roles = context.getBean(RoleMappingRegistry.class);
				GroupMappingRegistry groups = context.getBean(GroupMappingRegistry.class);
				AbacAttributeRegistry attributes = context.getBean(AbacAttributeRegistry.class);
				attributes.map("employee.department", AbacAttributeCategory.RESOURCE, AbacValueType.STRING,
						"employee.department");
				attributes.map("employee.organization", AbacAttributeCategory.RESOURCE,
						AbacValueType.STRING, "employee.organization");

				Resource employeeRecord = Resource.of("employee-record", "emp-7");
				Action read = Action.of("READ");
				Permission permission = Permission.of("EMPLOYEE_READ");
				permissions.define(PermissionDefinition.of(permission, employeeRecord, read));
				roles.mapPermission(Role.configured("MANAGER"), permission);
				groups.mapPermission(Group.of("FINANCE"), permission);

				DefaultAuthorizationCoordinator coordinator = assertInstanceOf(DefaultAuthorizationCoordinator.class,
						context.getBean(AuthorizationCoordinator.class));
				assertEquals(4, coordinator.contributors().size());
				assertTrue(coordinator.contributors().stream()
					.anyMatch(RbacAuthorizationContributor.class::isInstance));
				assertTrue(coordinator.contributors().stream()
					.anyMatch(GroupAuthorizationContributor.class::isInstance));
				assertTrue(coordinator.contributors().stream()
					.anyMatch(PermissionAuthorizationContributor.class::isInstance));
				assertTrue(coordinator.contributors().stream()
					.anyMatch(AbacAuthorizationContributor.class::isInstance));

				AuthorizationDecision allowed = coordinator.authorize(composedRequest("sales", "acme",
						AuthenticationContext.builder("alice")
							.role("MANAGER")
							.group("FINANCE")
							.attributes(Map.of("department", "sales", "organization", "acme",
									"designation", "manager"))
							.build()));
				assertTrue(allowed.isAllowed(), allowed::toString);
				assertTrue(allowed.reasonCodes().contains(AbacReasonCodes.REQUIREMENT_SATISFIED));

				AuthorizationDecision departmentMismatch = coordinator.authorize(composedRequest("engineering",
						"acme",
						AuthenticationContext.builder("alice")
							.role("MANAGER")
							.group("FINANCE")
							.attributes(Map.of("department", "sales", "organization", "acme",
									"designation", "manager"))
							.build()));
				assertTrue(departmentMismatch.isDenied());
				assertTrue(departmentMismatch.reasonCodes().contains(AbacReasonCodes.CONDITION_NOT_SATISFIED));

				AuthorizationDecision missingRoleAndGroup = coordinator.authorize(composedRequest("sales", "acme",
						AuthenticationContext.builder("alice")
							.attributes(Map.of("department", "sales", "organization", "acme",
									"designation", "manager"))
							.build()));
				assertTrue(missingRoleAndGroup.isDenied());
				assertTrue(missingRoleAndGroup.reasonCodes().stream()
					.anyMatch(reason -> reason.contains("ROLE_") || reason.contains("GROUP_")));
			});
	}

	private static AuthorizationRequest composedRequest(String resourceDepartment, String resourceOrganization,
			AuthenticationContext principal) {
		Resource resource = Resource.of("employee-record", "emp-7");
		Action action = Action.of("READ");
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal, resource, action)
			.tenant(TenantContext.of("tenant-a"))
			.attribute("employee.department", resourceDepartment)
			.attribute("employee.organization", resourceOrganization)
			.requiredPermission(Permission.of("EMPLOYEE_READ"));
		GroupAuthorizationAttributes.requiredGroups(builder,
				List.of(GroupRequirement.group("FINANCE")));
		RbacAuthorizationAttributes.requiredRoles(builder,
				List.of(RoleRequirement.configured("MANAGER")));
		AbacAuthorizationAttributes.require(builder,
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT,
						"employee.department"),
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_ORGANIZATION,
						"employee.organization"),
				AbacCondition.equals(AbacBuiltInAttributes.USER_DESIGNATION, "manager"));
		return builder.build();
	}

	private static AuthorizationRequest customRequest(String resourceId, String applicationId,
			String resourceDepartmentKey, String resourceDepartment) {
		AuthenticationContext principal = AuthenticationContext.builder("alice")
			.roles(List.of("MANAGER"))
			.groups(List.of("FINANCE"))
			.attributes(Map.of("department", "sales", "designation", "manager", "organization",
					"acme"))
			.build();
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal,
				Resource.of("employee-record", resourceId), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.correlationId(new CorrelationId("corr-1"))
			.attribute("employee.department", resourceDepartment)
			.attribute("employee.organization", "acme")
			.attribute("approved", true);
		if (applicationId != null) {
			builder.applicationId(applicationId);
		}
		AbacAuthorizationAttributes.require(builder,
				AbacCondition.greaterThan("custom.risk", 8),
				AbacCondition.equals("environment.region", "eu"),
				AbacCondition.equals(AbacBuiltInAttributes.OWNERSHIP_OWNED, true),
				AbacCondition.equals(AbacBuiltInAttributes.TIME_NOW, NOW),
				AbacCondition.equalsToAttribute(AbacBuiltInAttributes.USER_DEPARTMENT,
						resourceDepartmentKey),
				AbacCondition.custom("approval", Map.of("level", 1)));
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
	static class CustomAbacComponentsConfiguration {

		@Bean
		AbacEnvironment customAbacEnvironment() {
			return AbacEnvironment.of(Map.of("region", "eu"));
		}

		@Bean
		AttributeProvider customAttributeProvider() {
			return request -> Map.of("risk", 9);
		}

		@Bean
		OwnershipResolver customOwnershipResolver() {
			return request -> request.resource().id().map("owned-1"::equals).orElse(false);
		}

		@Bean
		Clock customClock() {
			return Clock.fixed(NOW, ZoneOffset.UTC);
		}

		@Bean
		AbacConditionEvaluator customApprovalEvaluator() {
			return new AbacConditionEvaluator() {
				@Override
				public String type() {
					return "approval";
				}

				@Override
				public boolean evaluate(AbacCondition condition, AbacEvaluationContext context) {
					Object level = condition.parameters().get("level");
					Object region = context.findAttribute("environment.region").orElse(null);
					return Integer.valueOf(1).equals(level)
							&& context.request().applicationId().isPresent()
							&& Boolean.TRUE.equals(context.request().attributes().get("approved"))
							&& "eu".equals(region);
				}
			};
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomAbacBeansConfiguration {

		@Bean
		AbacEnvironment customAbacEnvironment() {
			return AbacEnvironment.of(Map.of("region", "eu"));
		}

		@Bean
		AbacAttributeRegistry customAbacAttributeRegistry() {
			DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
			registry.map("custom.marker", AbacAttributeCategory.CUSTOM, AbacValueType.STRING,
					"marker");
			return registry;
		}

		@Bean
		AbacAttributeResolver customAbacAttributeResolver() {
			return request -> new AbacResolvedAttributes(Map.of("user.subject", "alice"));
		}

		@Bean
		AbacAuthorizationContributor customAbacAuthorizationContributor(AbacAttributeResolver resolver) {
			return new AbacAuthorizationContributor(resolver);
		}

	}

}
