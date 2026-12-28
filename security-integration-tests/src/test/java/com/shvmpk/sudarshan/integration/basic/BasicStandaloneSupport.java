package com.shvmpk.sudarshan.integration.basic;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.preset.SudarshanOpenApiEnvironmentPostProcessor;
import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;
import com.shvmpk.sudarshan.integration.support.FilteredClassLoaderFixtures;

import jakarta.servlet.Filter;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.util.ClassUtils;
import org.springframework.web.context.ConfigurableWebApplicationContext;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Shared helpers for the Basic standalone-operation tests: a minimal starter-only
 * consumer, filtered-classpath assertions, and MockMvc wiring.
 */
final class BasicStandaloneSupport {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private static final List<String> OPTIONAL_BEAN_PACKAGES = List.of("com.shvmpk.sudarshan.authorization.",
			"com.shvmpk.sudarshan.abac.", "com.shvmpk.sudarshan.policy.", "com.shvmpk.sudarshan.multitenancy.",
			"com.shvmpk.sudarshan.audit.", "org.springframework.data.redis.", "org.flywaydb.", "jakarta.persistence.",
			"org.hibernate.", "io.micrometer.", "org.springdoc.", "io.swagger.");

	private static final List<String> OPTIONAL_ABSENT_CLASSES = List.of(
			"com.shvmpk.sudarshan.authorization.AuthorizationModule", "com.shvmpk.sudarshan.abac.AbacModule",
			"com.shvmpk.sudarshan.policy.PolicyModule", "com.shvmpk.sudarshan.multitenancy.MultitenancyModule",
			"com.shvmpk.sudarshan.audit.AuditModule",
			"org.springframework.data.redis.connection.RedisConnectionFactory", "org.flywaydb.core.Flyway",
			"jakarta.persistence.EntityManagerFactory", "io.micrometer.core.instrument.MeterRegistry",
			"org.springdoc.core.customizers.OpenApiCustomizer", "com.bisnode.opa.client.OpaClient");

	private BasicStandaloneSupport() {
	}

	static WebApplicationContextRunner basicConsumerRunner() {
		return new WebApplicationContextRunner().withClassLoader(FilteredClassLoaderFixtures.withoutOptionalModules())
			.withUserConfiguration(MinimalBasicConsumer.class)
			.withPropertyValues("spring.autoconfigure.exclude="
					+ "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration,"
					+ "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration,"
					+ "org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration,"
					+ "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration,"
					+ "org.springframework.boot.data.redis.autoconfigure.DataRedisReactiveAutoConfiguration,"
					+ "org.springframework.boot.jdbc.autoconfigure.health.DataSourceHealthContributorAutoConfiguration")
			.withInitializer(context -> {
				SpringApplication application = new SpringApplication();
				new PresetDefaultsEnvironmentPostProcessor().postProcessEnvironment(context.getEnvironment(),
						application);
				new SudarshanOpenApiEnvironmentPostProcessor().postProcessEnvironment(context.getEnvironment(),
						application);
			});
	}

	static MockMvc mockMvc(WebApplicationContext context) {
		CorrelationIdFilter correlationIdFilter = context.getBean(CorrelationIdFilter.class);
		Filter springSecurityFilterChain = context.getBean("springSecurityFilterChain", Filter.class);
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(correlationIdFilter, springSecurityFilterChain)
			.build();
	}

	static void assertBasicOnlyClasspathAndBeans(ConfigurableWebApplicationContext context) {
		ClassLoader classLoader = context.getBeanFactory().getBeanClassLoader();
		for (String requiredBasicClass : List.of("com.shvmpk.sudarshan.core.error.SecurityErrorCode",
				"com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationConverter",
				"com.shvmpk.sudarshan.keycloak.jwt.KeycloakRoleConverter",
				"com.shvmpk.sudarshan.exceptions.SudarshanAuthenticationEntryPoint",
				"com.shvmpk.sudarshan.autoconfigure.SudarshanSecurityFilterChainAutoConfiguration")) {
			assertTrue(ClassUtils.isPresent(requiredBasicClass, classLoader),
					() -> "Basic module class must remain present: " + requiredBasicClass);
		}
		for (String optionalClass : OPTIONAL_ABSENT_CLASSES) {
			assertFalse(ClassUtils.isPresent(optionalClass, classLoader),
					() -> "optional class must be absent from the Basic classpath: " + optionalClass);
		}

		assertNotNull(context.getBean(JwtDecoder.class));
		assertNotNull(context.getBean(SecurityFilterChain.class));
		assertEquals(0, context.getBeanNamesForType(DataSource.class).length,
				"Basic must not create a datasource bean");
		assertFalse(context.containsBean("dataSource"), "Basic must not create a datasource bean");
		assertFalse(context.containsBean("entityManagerFactory"), "Basic must not create JPA beans");
		assertFalse(context.containsBean("redisConnectionFactory"), "Basic must not create Redis beans");
		assertFalse(context.containsBean("opaClient"), "Basic must not create OPA beans");
		assertFalse(context.containsBean("sudarshanOpenApiSanitizer"), "Basic must not enable OpenAPI beans");

		for (String beanName : context.getBeanFactory().getBeanDefinitionNames()) {
			BeanDefinition definition = context.getBeanFactory().getBeanDefinition(beanName);
			String beanClassName = definition.getBeanClassName();
			if (beanClassName != null) {
				assertFalse(isOptionalBeanClass(beanClassName),
						() -> "Basic registered optional bean class " + beanClassName + " as " + beanName);
			}
			Class<?> beanType = context.getType(beanName);
			if (beanType != null) {
				assertFalse(isOptionalBeanClass(beanType.getName()),
						() -> "Basic registered optional bean type " + beanType.getName() + " as " + beanName);
			}
		}
	}

	private static boolean isOptionalBeanClass(String className) {
		for (String prefix : OPTIONAL_BEAN_PACKAGES) {
			if (className.startsWith(prefix)) {
				return true;
			}
		}
		return false;
	}

	static void assertSafeError(MockHttpServletResponse response, int expectedStatus, String expectedErrorCode,
			String expectedPath) throws Exception {
		assertEquals(expectedStatus, response.getStatus());
		assertNotNull(response.getContentType(), "error response must carry a content type");
		assertTrue(MediaType.parseMediaType(response.getContentType()).isCompatibleWith(MediaType.APPLICATION_JSON),
				"error response must be JSON");
		String content = response.getContentAsString(StandardCharsets.UTF_8);
		assertFalse(content.contains("Exception"), () -> "error response leaked exception details: " + content);
		assertFalse(content.contains("trace"), () -> "error response leaked a trace field: " + content);
		JsonNode json = JSON_MAPPER.readTree(content);
		Set<String> fields = new HashSet<>();
		json.propertyNames().forEach(fields::add);
		assertEquals(Set.of("timestamp", "status", "error", "message", "path", "correlationId"), fields);
		assertEquals(expectedStatus, json.get("status").asInt());
		assertEquals(expectedErrorCode, json.get("error").asString());
		assertEquals(expectedPath, json.get("path").asString());
		assertNotNull(response.getHeader("X-Correlation-ID"));
	}

}
