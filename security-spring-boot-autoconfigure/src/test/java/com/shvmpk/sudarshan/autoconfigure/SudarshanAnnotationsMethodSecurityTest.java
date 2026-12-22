package com.shvmpk.sudarshan.autoconfigure;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.authorization.annotations.AnnotationAuthorizationManager;
import com.shvmpk.sudarshan.authorization.annotations.MethodAuthorizationEvaluator;
import com.shvmpk.sudarshan.authorization.annotations.MethodAuthorizationRequestResolver;
import com.shvmpk.sudarshan.authorization.annotations.MethodPrincipalResolver;
import com.shvmpk.sudarshan.authorization.annotations.RequireAnyRole;
import com.shvmpk.sudarshan.authorization.annotations.RequireGroup;
import com.shvmpk.sudarshan.authorization.annotations.RequireOwnership;
import com.shvmpk.sudarshan.authorization.annotations.RequirePermission;
import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.ownership.OwnershipAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.DefaultPermissionRegistry;
import com.shvmpk.sudarshan.authorization.permissions.PermissionDefinition;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies framework authorization annotations through Spring Security method
 * security proxies, dynamic coordinator evaluation, combinations, ownership
 * SPI delegation, and application bean overrides.
 */
class SudarshanAnnotationsMethodSecurityTest {

	private final ApplicationContextRunner baseContextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties())
		.withPropertyValues("enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.annotations.enabled=true",
				"enterprise.security.authorization.permissions.enabled=true",
				"enterprise.security.authorization.groups.enabled=true",
				"enterprise.security.authorization.rbac.enabled=true");

	private final ApplicationContextRunner contextRunner = this.baseContextRunner
		.withUserConfiguration(AnnotationTestConfiguration.class);

	@AfterEach
	void clearSecurityContext() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void evaluatesEachAnnotationAndCombinationsDynamically() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			AnnotatedService service = context.getBean(AnnotatedService.class);

			AuthenticationContext authorized = AuthenticationContext.builder("alice")
				.role("VIEWER")
				.role("ADMIN")
				.group("FINANCE")
				.build();
			assertEquals("permission-ok", invoke(service::permission, authorized));
			assertEquals("group-ok", invoke(service::group, authorized));
			assertEquals("any-role-ok", invoke(service::anyRole, authorized));
			assertEquals("ownership-ok", invoke(service::ownership, authorized));
			assertEquals("combined-ok", invoke(service::combined, authorized));

			AuthenticationContext unknown = AuthenticationContext.of("bob");
			assertDenied(service::permission, unknown);
			assertDenied(service::group, unknown);
			assertDenied(service::anyRole, unknown);
			assertDenied(service::ownership, unknown);
			assertDenied(service::combined, unknown);

			AuthenticationContext viewerOnly = AuthenticationContext.builder("bob")
				.role("VIEWER")
				.build();
			assertEquals("permission-ok", invoke(service::permission, viewerOnly));
			assertDenied(service::group, viewerOnly);
			assertDenied(service::anyRole, viewerOnly);
			assertDenied(service::ownership, viewerOnly);
			assertDenied(service::combined, viewerOnly);

			AuthenticationContext missingAnyRole = AuthenticationContext.builder("alice")
				.role("VIEWER")
				.group("FINANCE")
				.build();
			assertEquals("permission-ok", invoke(service::permission, missingAnyRole));
			assertEquals("group-ok", invoke(service::group, missingAnyRole));
			assertEquals("ownership-ok", invoke(service::ownership, missingAnyRole));
			assertDenied(service::anyRole, missingAnyRole);
			assertDenied(service::combined, missingAnyRole);

			AuthenticationContext missingGroup = AuthenticationContext.builder("alice")
				.role("VIEWER")
				.role("ADMIN")
				.build();
			assertEquals("permission-ok", invoke(service::permission, missingGroup));
			assertEquals("any-role-ok", invoke(service::anyRole, missingGroup));
			assertEquals("ownership-ok", invoke(service::ownership, missingGroup));
			assertDenied(service::group, missingGroup);
			assertDenied(service::combined, missingGroup);

			AuthenticationContext nonOwner = AuthenticationContext.builder("carol")
				.role("VIEWER")
				.role("ADMIN")
				.group("FINANCE")
				.build();
			assertEquals("permission-ok", invoke(service::permission, nonOwner));
			assertEquals("group-ok", invoke(service::group, nonOwner));
			assertEquals("any-role-ok", invoke(service::anyRole, nonOwner));
			assertDenied(service::ownership, nonOwner);
			assertDenied(service::combined, nonOwner);
		});
	}

	@Test
	void deniesMissingInvalidAndAnonymousPrincipalsWithoutSilentAllow() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			AnnotatedService service = context.getBean(AnnotatedService.class);
			InvalidAnnotationService invalid = context.getBean(InvalidAnnotationService.class);
			AuthenticationContext authorized = AuthenticationContext.builder("alice")
				.role("VIEWER")
				.role("ADMIN")
				.group("FINANCE")
				.build();

			SecurityContextHolder.clearContext();
			assertThrows(AccessDeniedException.class, service::permission);

			AnonymousAuthenticationToken anonymous = new AnonymousAuthenticationToken("anonymous-key",
					"anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
			SecurityContextHolder.getContext().setAuthentication(anonymous);
			assertThrows(AccessDeniedException.class, service::permission);

			assertDenied(invalid::emptyPermission, authorized);
			assertDenied(invalid::blankGroup, authorized);
			assertDenied(invalid::conflictingResources, authorized);
			assertDenied(invalid::blankOwnershipResource, authorized);
		});
	}

	@Test
	void findsAnnotationsOnClassInterfaceAndSuperclassMethods() {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			AuthenticationContext finance = AuthenticationContext.builder("alice")
				.group("FINANCE")
				.build();
			AuthenticationContext audit = AuthenticationContext.builder("alice")
				.group("AUDIT")
				.build();

			ClassAnnotatedService classAnnotated = context.getBean(ClassAnnotatedService.class);
			assertEquals("class-ok", invoke(classAnnotated::operation, finance));
			assertDenied(classAnnotated::operation, audit);

			OverrideService override = context.getBean(OverrideService.class);
			assertEquals("override-ok", invoke(override::override, audit));
			assertDenied(override::override, finance);

			ContractService contract = context.getBean(ContractService.class);
			assertEquals("contract-ok", invoke(contract::contract, finance));
			assertDenied(contract::contract, audit);

			ChildAnnotatedService inherited = context.getBean(ChildAnnotatedService.class);
			assertEquals("inherited-ok", invoke(inherited::inherited, audit));
			assertDenied(inherited::inherited, finance);
		});
	}

	@Test
	void customEvaluatorBeanReplacesFrameworkEvaluator() {
		this.contextRunner.withUserConfiguration(CustomEvaluatorConfiguration.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.containsBean("customMethodAuthorizationEvaluator"));
			assertFalse(context.containsBean("methodAuthorizationEvaluator"));
			assertEquals("customMethodAuthorizationEvaluator",
					context.getBeanNamesForType(MethodAuthorizationEvaluator.class)[0]);
			CustomEvaluatorState state = context.getBean(CustomEvaluatorState.class);
			AnnotatedService service = context.getBean(AnnotatedService.class);
			AuthenticationContext authorized = AuthenticationContext.builder("alice")
				.role("VIEWER")
				.role("ADMIN")
				.group("FINANCE")
				.build();

			authenticate(authorized);
			AccessDeniedException denied = assertThrows(AccessDeniedException.class, service::permission);
			assertEquals("Access Denied", denied.getMessage());
			assertEquals(authorized, state.evaluated().get());

			InvalidAnnotationService invalid = context.getBean(InvalidAnnotationService.class);
			assertThrows(AccessDeniedException.class, invalid::emptyPermission);
		});
	}

	@Test
	void customRequestAndPrincipalResolversReplaceDefaults() {
		this.contextRunner.withUserConfiguration(CustomResolversConfiguration.class).run(context -> {
			assertNull(context.getStartupFailure());
			assertTrue(context.containsBean("customPrincipalResolver"));
			assertTrue(context.containsBean("customRequestResolver"));
			assertFalse(context.containsBean("methodPrincipalResolver"));
			assertFalse(context.containsBean("methodAuthorizationRequestResolver"));
			CustomRequestService service = context.getBean(CustomRequestService.class);

			TestingAuthenticationToken authentication = new TestingAuthenticationToken("external-subject",
					"credentials");
			authentication.setAuthenticated(true);
			SecurityContextHolder.getContext().setAuthentication(authentication);
			assertEquals("custom-request-ok", service.customRequest());

			SecurityContextHolder.clearContext();
			assertThrows(AccessDeniedException.class, service::customRequest);
		});
	}

	@Test
	void annotationBeansAreAbsentWhenAnnotationsFeatureIsDisabled() {
		this.baseContextRunner
			.withPropertyValues("enterprise.security.authorization.annotations.enabled=false",
					"enterprise.security.authorization.permissions.enabled=false",
					"enterprise.security.authorization.groups.enabled=false",
					"enterprise.security.authorization.rbac.enabled=false")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.getBeansOfType(MethodPrincipalResolver.class).isEmpty());
				assertTrue(context.getBeansOfType(MethodAuthorizationRequestResolver.class).isEmpty());
				assertTrue(context.getBeansOfType(MethodAuthorizationEvaluator.class).isEmpty());
				assertTrue(context.getBeansOfType(AnnotationAuthorizationManager.class).isEmpty());
				assertTrue(context.getBeansOfType(OwnershipAuthorizationContributor.class).isEmpty());
				assertFalse(context.containsBean("authorizationAnnotationMethodInterceptor"));
			});
	}

	private static String invoke(ThrowingSupplier<String> invocation, AuthenticationContext principal) {
		authenticate(principal);
		try {
			return invocation.get();
		}
		catch (RuntimeException failure) {
			throw failure;
		}
		catch (Exception failure) {
			throw new AssertionError(failure);
		}
	}

	private static void assertDenied(Executable executable, AuthenticationContext principal) {
		authenticate(principal);
		assertThrows(AccessDeniedException.class, executable);
	}

	private static void authenticate(AuthenticationContext principal) {
		Jwt jwt = Jwt.withTokenValue("test-token")
			.header("alg", "RS256")
			.subject(principal.subject())
			.issuedAt(Instant.now().minusSeconds(5))
			.expiresAt(Instant.now().plusSeconds(300))
			.build();
		SudarshanJwtAuthenticationToken authentication = new SudarshanJwtAuthenticationToken(jwt, List.of(),
				principal);
		SecurityContextHolder.getContext().setAuthentication(authentication);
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

	@FunctionalInterface
	private interface ThrowingSupplier<T> {

		T get() throws Exception;

	}

	@Configuration(proxyBeanMethods = false)
	static class AnnotationTestConfiguration {

		@Bean
		PermissionRegistry permissionRegistry() {
			DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
			registry.define(PermissionDefinition.of(Permission.of("REPORT_EXPORT"), Resource.of("report"),
					Action.of("EXPORT")));
			registry.define(PermissionDefinition.of(Permission.of("CUSTOM_PERMISSION"),
					Resource.of("custom-resource"), Action.of("CUSTOM_ACTION")));
			return registry;
		}

		@Bean
		RoleMappingRegistry roleMappingRegistry() {
			DefaultRoleMappingRegistry registry = new DefaultRoleMappingRegistry();
			registry.mapPermission(Role.configured("VIEWER"), Permission.of("REPORT_EXPORT"));
			registry.mapPermission(Role.configured("VIEWER"), Permission.of("CUSTOM_PERMISSION"));
			return registry;
		}

		@Bean
		GroupMappingRegistry groupMappingRegistry() {
			return new DefaultGroupMappingRegistry();
		}

		@Bean
		OwnershipResolver ownershipResolver() {
			return request -> "alice".equals(request.principal().subject())
					&& "report".equals(request.resource().type());
		}

		@Bean
		AnnotatedService annotatedService() {
			return new AnnotatedService();
		}

		@Bean
		InvalidAnnotationService invalidAnnotationService() {
			return new InvalidAnnotationService();
		}

		@Bean
		ClassAnnotatedService classAnnotatedService() {
			return new ClassAnnotatedService();
		}

		@Bean
		OverrideService overrideService() {
			return new OverrideService();
		}

		@Bean
		ContractService contractService() {
			return new ContractServiceImpl();
		}

		@Bean
		ChildAnnotatedService childAnnotatedService() {
			return new ChildAnnotatedService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomEvaluatorConfiguration {

		@Bean
		CustomEvaluatorState customEvaluatorState() {
			return new CustomEvaluatorState();
		}

		@Bean
		MethodAuthorizationEvaluator customMethodAuthorizationEvaluator(CustomEvaluatorState state) {
			return (principal, invocation) -> {
				state.evaluated().set(principal);
				return AuthorizationDecision.deny("CUSTOM_EVALUATOR_DENY");
			};
		}

	}

	static final class CustomEvaluatorState {

		private final AtomicReference<AuthenticationContext> evaluated = new AtomicReference<>();

		AtomicReference<AuthenticationContext> evaluated() {
			return this.evaluated;
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomResolversConfiguration {

		@Bean
		MethodPrincipalResolver customPrincipalResolver() {
			return authentication -> Optional.of(AuthenticationContext.builder("mapped-alice")
				.role("VIEWER")
				.build());
		}

		@Bean
		MethodAuthorizationRequestResolver customRequestResolver() {
			return (principal, invocation) -> AuthorizationRequest.builder(principal,
					Resource.of("custom-resource"), Action.of("CUSTOM_ACTION")).build();
		}

		@Bean
		CustomRequestService customRequestService() {
			return new CustomRequestService();
		}

	}

	public static class AnnotatedService {

		@RequirePermission(value = "REPORT_EXPORT", resource = "report", action = "EXPORT")
		public String permission() {
			return "permission-ok";
		}

		@RequireGroup("FINANCE")
		public String group() {
			return "group-ok";
		}

		@RequireAnyRole({ "ADMIN", "MANAGER" })
		public String anyRole() {
			return "any-role-ok";
		}

		@RequireOwnership(resource = "report", action = "DELETE")
		public String ownership() {
			return "ownership-ok";
		}

		@RequirePermission(value = "REPORT_EXPORT", resource = "report", action = "EXPORT")
		@RequireGroup("FINANCE")
		@RequireAnyRole({ "ADMIN", "MANAGER" })
		@RequireOwnership(resource = "report", action = "EXPORT")
		public String combined() {
			return "combined-ok";
		}

	}

	public static class InvalidAnnotationService {

		@RequirePermission({})
		public String emptyPermission() {
			return "empty-ok";
		}

		@RequireGroup(" ")
		public String blankGroup() {
			return "blank-ok";
		}

		@RequirePermission(value = "REPORT_EXPORT", resource = "report")
		@RequireGroup(value = "FINANCE", resource = "other-resource")
		public String conflictingResources() {
			return "conflict-ok";
		}

		@RequireOwnership(resource = " ")
		public String blankOwnershipResource() {
			return "blank-ownership-ok";
		}

	}

	@RequireGroup("FINANCE")
	public static class ClassAnnotatedService {

		public String operation() {
			return "class-ok";
		}

	}

	@RequireGroup("FINANCE")
	public static class OverrideService {

		@RequireGroup("AUDIT")
		public String override() {
			return "override-ok";
		}

	}

	public interface ContractService {

		@RequireGroup("FINANCE")
		String contract();

	}

	public static class ContractServiceImpl implements ContractService {

		@Override
		public String contract() {
			return "contract-ok";
		}

	}

	public static class ParentAnnotatedService {

		@RequireGroup("AUDIT")
		public String inherited() {
			return "inherited-ok";
		}

	}

	public static class ChildAnnotatedService extends ParentAnnotatedService {

	}

	public static class CustomRequestService {

		@RequirePermission("CUSTOM_PERMISSION")
		public String customRequest() {
			return "custom-request-ok";
		}

	}

}
