package com.shvmpk.sudarshan.autoconfigure;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.ConfigurationTestSupport;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.config.RbacProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.startup.SudarshanStartupValidationBeanFactoryPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies root auto-configuration, property registration, startup validation
 * integration, conditional guards, override conventions, and safe feature-map logging.
 */
@ExtendWith(OutputCaptureExtension.class)
class SudarshanStartupAutoConfigurationTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults());

	@Test
	void basicPresetStartsAndRegistersAllTypedProperties() {
		this.contextRunner.withPropertyValues(baseKeycloakProperties()).run(context -> {
			assertNull(context.getStartupFailure());
			for (Class<?> propertiesClass : ConfigurationTestSupport.ALL_PROPERTIES_CLASSES) {
				assertNotNull(context.getBean(propertiesClass), () -> "missing properties bean " + propertiesClass);
			}
			assertEquals(Preset.BASIC, context.getBean(SudarshanSecurityProperties.class).getPreset());
			assertEquals("https://keycloak.example.test", context.getBean(KeycloakProperties.class).getServerUrl());
			assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
			assertFalse(context.getBean(RbacProperties.class).isEnabled());
			assertTrue(context.containsBean("sudarshanStartupValidationBeanFactoryPostProcessor"));
		});
	}

	@Test
	void presetValueIsResolvedCaseInsensitivelyAndTrimmedAtStartup() {
		this.contextRunner.withPropertyValues(baseKeycloakProperties())
			.withPropertyValues("enterprise.security.preset=  bAsIc  ")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertEquals(Preset.BASIC, context.getBean(SudarshanSecurityProperties.class).getPreset());
				assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
			});
	}

	@Test
	void lockedBasicFlagFailsStartupBeforeFeatureBeans() {
		this.contextRunner.withPropertyValues(baseKeycloakProperties())
			.withPropertyValues("enterprise.security.enabled=false")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause, "startup failure must be caused by sanitized configuration exception");
				assertTrue(cause.getMessages().contains(ValidationMessages.FRAMEWORK_ENABLED_LOCKED));
			});
	}

	@Test
	void explicitPropertyOverridesPresetDefaultBeforeConditionalEvaluation() {
		this.contextRunner.withPropertyValues(baseKeycloakProperties())
			.withPropertyValues("enterprise.security.authorization.enabled=true")
			.withPropertyValues("enterprise.security.cors.allowed-origins=https://app.example.test")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.getBean(AuthorizationProperties.class).isEnabled(),
						"explicit property must override the Basic preset default");
				assertFalse(context.getBean(RbacProperties.class).isEnabled(),
						"other Basic preset defaults must remain false");
				assertEquals("https://app.example.test",
						context.getBean(com.shvmpk.sudarshan.autoconfigure.config.CorsProperties.class)
							.getAllowedOrigins()
							.get(0));
			});
	}

	@Test
	void enabledFeatureWithMissingModuleFailsWithActionableSanitizedMessage() {
		this.contextRunner
			.withClassLoader(new FilteredClassLoader(
					name -> "com.shvmpk.sudarshan.authorization.AuthorizationModule".equals(name)))
			.withPropertyValues(baseKeycloakProperties())
			.withPropertyValues("enterprise.security.authorization.enabled=true")
			.withPropertyValues("enterprise.security.authorization.rbac.enabled=true")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				String expected = ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
					.replace("{feature}", "RBAC authorization")
					.replace("{property}", "enterprise.security.authorization.rbac.enabled")
					.replace("{module}", "security-authorization")
					.replace("{className}", "com.shvmpk.sudarshan.authorization.AuthorizationModule");
				assertTrue(cause.getMessages().contains(expected), () -> "unexpected messages: " + cause.getMessages());
				assertTrue(cause.getMessages()
					.stream()
					.allMatch(message -> message.contains("add module") || message.contains("disable")));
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
	void effectiveFeatureMapLogsOnlyPresetProviderAndFeatureStates(CapturedOutput output) {
		this.contextRunner.withPropertyValues(baseKeycloakProperties())
			.withPropertyValues("enterprise.security.keycloak.admin.base-url=https://admin-url-secret.internal",
					"enterprise.security.keycloak.admin.client-id=admin-client-secret",
					"enterprise.security.keycloak.admin.client-secret=super-secret-admin-password",
					"enterprise.security.cors.allowed-origins[0]=https://origin-secret.example.test",
					"enterprise.security.integrations.redis.url=rediss://redis-url-secret.internal:6379/0",
					"enterprise.security.integrations.redis.password=super-secret-redis-password")
			.run(context -> assertNull(context.getStartupFailure()));

		String logLine = output.getAll()
			.lines()
			.filter(line -> line.contains("Sudarshan effective feature map:"))
			.findFirst()
			.orElseThrow(() -> new AssertionError("effective feature map was not logged: " + output.getAll()));
		assertTrue(logLine.contains("preset=BASIC"));
		assertTrue(logLine.contains("provider=KEYCLOAK"));
		assertTrue(logLine.contains("framework=true"));
		assertTrue(logLine.contains("oauth2=true"));
		assertTrue(logLine.contains("authorization=false"));
		assertTrue(logLine.contains("rbac=false"));
		assertTrue(logLine.contains("audit-persistent=false"));
		assertTrue(logLine.contains("opa-integration=false"));
		assertTrue(logLine.contains("redis-integration=false"));
		for (String sensitive : List.of("https://", "secret", "super-secret", "password", "admin", "origin-secret",
				"redis-url-secret", "example.test")) {
			assertFalse(logLine.contains(sensitive),
					() -> "effective feature map leaked sensitive value fragment '" + sensitive + "': " + logLine);
		}
	}

	@Test
	void autoConfigurationImportsOrderingAndGuardsAreDeclared() throws Exception {
		ClassPathResource imports = new ClassPathResource(
				"META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports");
		List<String> lines = imports.getContentAsString(StandardCharsets.UTF_8)
			.lines()
			.map(String::trim)
			.filter(line -> !line.isEmpty() && !line.startsWith("#"))
			.toList();
		assertEquals(List.of(SudarshanAutoConfiguration.class.getName(),
				SudarshanErrorHandlingAutoConfiguration.class.getName(), SudarshanJwtAutoConfiguration.class.getName(),
				SudarshanSecurityFilterChainAutoConfiguration.class.getName(),
				SudarshanOpenApiAutoConfiguration.class.getName(),
				SudarshanPolicyPersistenceAutoConfiguration.class.getName(),
				SudarshanMultitenancyPersistenceAutoConfiguration.class.getName(),
				SudarshanAuditPersistenceAutoConfiguration.class.getName(),
				SudarshanRedisAutoConfiguration.class.getName(),
				SudarshanOptionalFeatureAutoConfiguration.class.getName(),
				SudarshanObservabilityAutoConfiguration.class.getName()), lines);

		AutoConfiguration root = SudarshanAutoConfiguration.class.getAnnotation(AutoConfiguration.class);
		assertNotNull(root);
		assertEquals(List.of(SudarshanOptionalFeatureAutoConfiguration.class), Arrays.asList(root.before()));
		AutoConfiguration errorHandling = SudarshanErrorHandlingAutoConfiguration.class
			.getAnnotation(AutoConfiguration.class);
		assertNotNull(errorHandling);
		assertEquals(List.of(SudarshanAutoConfiguration.class), Arrays.asList(errorHandling.after()));
		AutoConfiguration jwt = SudarshanJwtAutoConfiguration.class.getAnnotation(AutoConfiguration.class);
		assertNotNull(jwt);
		assertEquals(List.of(SudarshanAutoConfiguration.class), Arrays.asList(jwt.after()));
		assertEquals(List.of(SudarshanOptionalFeatureAutoConfiguration.class), Arrays.asList(jwt.before()));
		assertEquals(List
			.of("org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration"),
				Arrays.asList(jwt.beforeName()));
		AutoConfiguration optional = SudarshanOptionalFeatureAutoConfiguration.class
			.getAnnotation(AutoConfiguration.class);
		assertNotNull(optional);
		assertEquals(
				List.of(SudarshanAutoConfiguration.class, SudarshanPolicyPersistenceAutoConfiguration.class,
						SudarshanMultitenancyPersistenceAutoConfiguration.class,
						SudarshanAuditPersistenceAutoConfiguration.class, SudarshanRedisAutoConfiguration.class),
				Arrays.asList(optional.after()));

		Class<?>[] nestedConfigurations = SudarshanOptionalFeatureAutoConfiguration.class.getDeclaredClasses();
		assertEquals(17, nestedConfigurations.length);
		for (Class<?> nested : nestedConfigurations) {
			ConditionalOnProperty propertyCondition = nested.getAnnotation(ConditionalOnProperty.class);
			assertNotNull(propertyCondition, () -> "missing property guard on " + nested.getName());
			assertEquals("true", propertyCondition.havingValue(),
					() -> "guard must require enabled=true for " + nested.getName());
			ConditionalOnClass classCondition = nested.getAnnotation(ConditionalOnClass.class);
			assertNotNull(classCondition, () -> "missing class guard on " + nested.getName());
			assertTrue(classCondition.name().length > 0,
					() -> "class guard must use name= to avoid loading optional classes on " + nested.getName());
			Configuration configuration = nested.getAnnotation(Configuration.class);
			assertNotNull(configuration);
			assertFalse(configuration.proxyBeanMethods());
		}

		Method startupBean = SudarshanAutoConfiguration.class
			.getDeclaredMethod("sudarshanStartupValidationBeanFactoryPostProcessor", Environment.class);
		assertNotNull(startupBean.getAnnotation(Bean.class));
		assertNotNull(startupBean.getAnnotation(ConditionalOnMissingBean.class));
	}

	@Test
	void customStartupValidationPostProcessorReplacesFrameworkDefault() {
		this.contextRunner.withUserConfiguration(CustomValidationConfiguration.class)
			.withPropertyValues("enterprise.security.preset=basic")
			.run(context -> {
				assertNull(context.getStartupFailure(),
						"custom post-processor must replace the framework validation hook");
				assertTrue(context.containsBean("customStartupValidation"));
				assertFalse(context.containsBean("sudarshanStartupValidationBeanFactoryPostProcessor"));
			});
	}

	@Test
	void beanFactoryPostProcessorRunsBeforeInstantiationAtLowestOrder() {
		SudarshanStartupValidationBeanFactoryPostProcessor processor = new SudarshanStartupValidationBeanFactoryPostProcessor(
				new org.springframework.core.env.StandardEnvironment());
		assertEquals(org.springframework.core.Ordered.LOWEST_PRECEDENCE, processor.getOrder());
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
	static class CustomValidationConfiguration {

		@Bean
		SudarshanStartupValidationBeanFactoryPostProcessor customStartupValidation() {
			return new SudarshanStartupValidationBeanFactoryPostProcessor(
					new org.springframework.core.env.StandardEnvironment()) {
				@Override
				public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
					// deliberately no-op to prove replacement
				}
			};
		}

	}

}
