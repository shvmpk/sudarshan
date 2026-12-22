package com.shvmpk.sudarshan.autoconfigure;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.AuthorizationAnnotationRequirements;
import com.shvmpk.sudarshan.authorization.annotations.RequireAnyRole;
import com.shvmpk.sudarshan.authorization.annotations.RequireGroup;
import com.shvmpk.sudarshan.authorization.annotations.RequireOwnership;
import com.shvmpk.sudarshan.authorization.annotations.RequirePermission;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies fail-fast startup validation for framework authorization
 * annotations used while the annotations feature or a backing capability is
 * disabled, including inherited, interface, and superclass annotations.
 */
class SudarshanAuthorizationAnnotationStartupTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void disabledAnnotationsFeatureFailsFastForEveryAnnotation() {
		this.contextRunner
			.withPropertyValues(
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.annotations.enabled=false",
					"enterprise.security.authorization.permissions.enabled=true",
					"enterprise.security.authorization.groups.enabled=true",
					"enterprise.security.authorization.rbac.enabled=true")
			.withUserConfiguration(OwnershipResolverConfiguration.class,
					DisabledAnnotationsServiceConfiguration.class)
			.run(context -> {
				SudarshanConfigurationException failure = startupFailure(context.getStartupFailure());
				Set<String> expected = new LinkedHashSet<>();
				expected.add(requiredMessage("RequirePermission", "DisabledAnnotationsService.permission",
						"permissions", "enterprise.security.authorization.permissions.enabled"));
				expected.add(requiredMessage("RequireGroup", "DisabledAnnotationsService.group", "groups",
						"enterprise.security.authorization.groups.enabled"));
				expected.add(requiredMessage("RequireAnyRole", "DisabledAnnotationsService.anyRole", "rbac",
						"enterprise.security.authorization.rbac.enabled"));
				expected.add(requiredMessage("RequireOwnership", "DisabledAnnotationsService.ownership", "abac",
						"enterprise.security.authorization.abac.enabled"));
				assertEquals(expected, new LinkedHashSet<>(failure.getMessages()));
				assertEquals(4, failure.getMessages().size());
			});
	}

	@Test
	void disabledBackingCapabilitiesFailFastForMatchingAnnotations() {
		assertBackingFailure("PermissionServiceConfiguration", PermissionServiceConfiguration.class,
				"RequirePermission", "PermissionService.permission", "permissions",
				"enterprise.security.authorization.permissions.enabled");
		assertBackingFailure("GroupServiceConfiguration", GroupServiceConfiguration.class,
				"RequireGroup", "GroupService.group", "groups",
				"enterprise.security.authorization.groups.enabled");
		assertBackingFailure("AnyRoleServiceConfiguration", AnyRoleServiceConfiguration.class,
				"RequireAnyRole", "AnyRoleService.anyRole", "rbac",
				"enterprise.security.authorization.rbac.enabled");
		assertBackingFailure("OwnershipServiceConfiguration", OwnershipServiceConfiguration.class,
				"RequireOwnership", "OwnershipService.ownership", "abac",
				"enterprise.security.authorization.abac.enabled");
	}

	@Test
	void ownershipAnnotationStartsWithOwnershipResolverWhileAbacIsDisabled() {
		this.contextRunner
			.withPropertyValues(
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.annotations.enabled=true",
					"enterprise.security.authorization.abac.enabled=false")
			.withUserConfiguration(OwnershipResolverConfiguration.class, OwnershipServiceConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.containsBean("ownershipService"));
				assertTrue(context.containsBean("ownershipResolver"));
			});
	}

	@Test
	void scannerFindsAnnotationsOnClassesInterfacesAndSuperclasses() {
		this.contextRunner
			.withPropertyValues(
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.annotations.enabled=true")
			.withUserConfiguration(ClassInterfaceAndSuperclassServiceConfiguration.class)
			.run(context -> {
				SudarshanConfigurationException failure = startupFailure(context.getStartupFailure());
				Set<String> expected = new LinkedHashSet<>();
				expected.add(requiredMessage("RequirePermission", "ClassAnnotatedService", "permissions",
						"enterprise.security.authorization.permissions.enabled"));
				expected.add(requiredMessage("RequireGroup", "GroupContract.contract", "groups",
						"enterprise.security.authorization.groups.enabled"));
				expected.add(requiredMessage("RequireAnyRole", "ParentAnnotatedService.inherited", "rbac",
						"enterprise.security.authorization.rbac.enabled"));
				assertEquals(expected, new LinkedHashSet<>(failure.getMessages()));
				assertEquals(3, failure.getMessages().size());
			});
	}

	private void assertBackingFailure(String label, Class<?> configurationClass, String annotation,
			String methodOrClass, String feature, String backingProperty) {
		this.contextRunner
			.withPropertyValues(
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.annotations.enabled=true",
					backingProperty + "=false")
			.withUserConfiguration(configurationClass)
			.run(context -> {
				SudarshanConfigurationException failure = startupFailure(context.getStartupFailure());
				assertEquals(Set.of(requiredMessage(annotation, methodOrClass, feature, backingProperty)),
						new LinkedHashSet<>(failure.getMessages()), label);
			});
	}

	private static String requiredMessage(String annotation, String methodOrClass, String feature,
			String backingProperty) {
		return AuthorizationAnnotationRequirements.requiredMessage(annotation, methodOrClass, feature,
				backingProperty);
	}

	private static SudarshanConfigurationException startupFailure(Throwable failure) {
		assertNotNull(failure, "startup must fail");
		Set<Throwable> seen = new HashSet<>();
		for (Throwable current = failure; current != null && seen.add(current); current = current.getCause()) {
			if (current instanceof SudarshanConfigurationException configurationFailure) {
				return configurationFailure;
			}
		}
		throw new AssertionError("startup failure must be a SudarshanConfigurationException", failure);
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
	static class OwnershipResolverConfiguration {

		@Bean
		OwnershipResolver ownershipResolver() {
			return request -> true;
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class DisabledAnnotationsServiceConfiguration {

		@Bean
		DisabledAnnotationsService disabledAnnotationsService() {
			return new DisabledAnnotationsService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class PermissionServiceConfiguration {

		@Bean
		PermissionService permissionService() {
			return new PermissionService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class GroupServiceConfiguration {

		@Bean
		GroupService groupService() {
			return new GroupService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class AnyRoleServiceConfiguration {

		@Bean
		AnyRoleService anyRoleService() {
			return new AnyRoleService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class OwnershipServiceConfiguration {

		@Bean
		OwnershipService ownershipService() {
			return new OwnershipService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ClassInterfaceAndSuperclassServiceConfiguration {

		@Bean
		ClassAnnotatedService classAnnotatedService() {
			return new ClassAnnotatedService();
		}

		@Bean
		GroupContractImpl groupContract() {
			return new GroupContractImpl();
		}

		@Bean
		ChildAnnotatedService childAnnotatedService() {
			return new ChildAnnotatedService();
		}

	}

	static class DisabledAnnotationsService {

		@RequirePermission("REPORT_EXPORT")
		public void permission() {
		}

		@RequireGroup("FINANCE")
		public void group() {
		}

		@RequireAnyRole({ "ADMIN", "MANAGER" })
		public void anyRole() {
		}

		@RequireOwnership
		public void ownership() {
		}

	}

	static class PermissionService {

		@RequirePermission("REPORT_EXPORT")
		public void permission() {
		}

	}

	static class GroupService {

		@RequireGroup("FINANCE")
		public void group() {
		}

	}

	static class AnyRoleService {

		@RequireAnyRole({ "ADMIN", "MANAGER" })
		public void anyRole() {
		}

	}

	static class OwnershipService {

		@RequireOwnership
		public void ownership() {
		}

	}

	@RequirePermission("CLASS_PERMISSION")
	static class ClassAnnotatedService {

		public void operation() {
		}

	}

	interface GroupContract {

		@RequireGroup("FINANCE")
		String contract();

	}

	static class GroupContractImpl implements GroupContract {

		@Override
		public String contract() {
			return "contract";
		}

	}

	static class ParentAnnotatedService {

		@RequireAnyRole({ "ADMIN", "MANAGER" })
		public void inherited() {
		}

	}

	static class ChildAnnotatedService extends ParentAnnotatedService {

	}

}
