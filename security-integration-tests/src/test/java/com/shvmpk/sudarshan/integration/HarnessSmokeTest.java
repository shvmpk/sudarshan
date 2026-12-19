package com.shvmpk.sudarshan.integration;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.shvmpk.sudarshan.autoconfigure.SudarshanAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.SudarshanOptionalFeatureAutoConfiguration;
import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;
import com.shvmpk.sudarshan.integration.support.ComposeSmokeHooks;
import com.shvmpk.sudarshan.integration.support.FilteredClassLoaderFixtures;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.integration.support.SudarshanTestProperties;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.util.ClassUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit smoke tests proving the test harness dependencies and shared fixtures
 * work together without requiring Docker.
 */
class HarnessSmokeTest {

	@Test
	void junitAndMockitoAreUsableForSpiFixtures() {
		TenantResolver resolver = mock(TenantResolver.class);
		TenantResolutionRequest request = TenantResolutionRequest.builder().header("X-Tenant-Id", "tenant-a").build();
		when(resolver.resolve(any(TenantResolutionRequest.class)))
			.thenReturn(Optional.of(TenantContext.of("tenant-a")));

		assertEquals(Optional.of(TenantContext.of("tenant-a")), resolver.resolve(request));
		verify(resolver).resolve(request);
	}

	@Test
	void contextRunnerStartsBasicWithOptionalModulesFilteredOut() {
		new ApplicationContextRunner()
			.withClassLoader(FilteredClassLoaderFixtures.withoutOptionalModules())
			.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
					SudarshanOptionalFeatureAutoConfiguration.class))
			.withInitializer(context -> new PresetDefaultsEnvironmentPostProcessor()
				.postProcessEnvironment(context.getEnvironment(), new SpringApplication()))
			.withPropertyValues(SudarshanTestProperties.baseKeycloakProperties())
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertNotNull(context.getBean(SudarshanSecurityProperties.class));
				assertEquals(Preset.BASIC, context.getBean(SudarshanSecurityProperties.class).getPreset());
				assertFalse(context.getBean(AuthorizationProperties.class).isEnabled());
				assertEquals(FilteredClassLoader.class, context.getBeanFactory().getBeanClassLoader().getClass());
			});
	}

	@Test
	void filteredClassLoaderFixturesHidePackagesAndClassesAndKeepBasicClasses() throws Exception {
		FilteredClassLoader withoutOptional = FilteredClassLoaderFixtures.withoutOptionalModules();
		for (String markerClass : FilteredClassLoaderFixtures.OPTIONAL_MODULE_MARKER_CLASSES) {
			assertFalse(ClassUtils.isPresent(markerClass, withoutOptional), () -> markerClass + " must be hidden");
		}
		assertTrue(ClassUtils.isPresent("com.shvmpk.sudarshan.core.tenant.TenantResolver", withoutOptional));
		assertTrue(ClassUtils.isPresent(SudarshanAutoConfiguration.class.getName(), withoutOptional));
		assertTrue(ClassUtils.isPresent("org.hibernate.validator.internal.util.Version", withoutOptional),
				"Hibernate Validator must remain available for Basic validation");
		assertFalse(ClassUtils.isPresent("io.micrometer.observation.Observation", withoutOptional),
				"optional Micrometer libraries must be hidden");

		FilteredClassLoader hidingClass = FilteredClassLoaderFixtures.hidingClasses(SudarshanAutoConfiguration.class);
		assertFalse(ClassUtils.isPresent(SudarshanAutoConfiguration.class.getName(), hidingClass));
		assertThrows(ClassNotFoundException.class,
				() -> hidingClass.loadClass(SudarshanAutoConfiguration.class.getName()));

		FilteredClassLoader hidingPackage = FilteredClassLoaderFixtures
			.hidingPackages("com.shvmpk.sudarshan.autoconfigure.");
		assertFalse(ClassUtils.isPresent(SudarshanAutoConfiguration.class.getName(), hidingPackage));
		assertTrue(ClassUtils.isPresent("com.shvmpk.sudarshan.core.tenant.TenantResolver", hidingPackage));
	}

	@Test
	void pinnedImageFixtureContainsOnlyExplicitFinalizedTags() {
		assertEquals(7, PinnedImages.ALL.size());
		assertEquals(7, PinnedImages.byRole().size());
		Map<String, String> expected = Map.of(
				"keycloak", "quay.io/keycloak/keycloak:26.8.3",
				"postgresql", "postgres:19-alpine3.25",
				"redis", "redis:8.12.2-alpine",
				"opa", "openpolicyagent/opa:1.23.3-static",
				"prometheus", "prom/prometheus:v3.17.0-busybox",
				"grafana", "grafana/grafana:13.4.0-slim",
				"ryuk", "testcontainers/ryuk:0.14.0");
		assertEquals(expected, PinnedImages.byRole());
		for (String image : PinnedImages.ALL) {
			int lastSlash = image.lastIndexOf('/');
			int lastColon = image.lastIndexOf(':');
			assertTrue(lastColon > lastSlash, () -> "image must include an explicit tag: " + image);
			String tag = image.substring(lastColon + 1);
			assertFalse(tag.isBlank(), () -> "image tag must not be blank: " + image);
			assertFalse("latest".equals(tag), () -> "floating latest tag is forbidden: " + image);
		}
	}

	@Test
	void sharedTestPropertiesCoverBaseKeycloakSettings() {
		assertEquals(4, SudarshanTestProperties.baseKeycloakProperties().length);
		assertEquals(SudarshanTestProperties.KEYCLOAK_SERVER_URL,
				SudarshanTestProperties.baseKeycloakMap().get(SudarshanTestProperties.KEYCLOAK_SERVER_URL_PROPERTY));
		assertTrue(SudarshanTestProperties.KEYCLOAK_ISSUER_URI.endsWith("/realms/" + SudarshanTestProperties.KEYCLOAK_REALM));
		List<String> properties = List.of(SudarshanTestProperties.baseKeycloakProperties());
		assertTrue(properties.stream().allMatch(property -> property.contains("=")));
	}

	@Test
	void composeSmokeHookIsDisabledByDefaultOutsideItsProfile() {
		assertFalse(ComposeSmokeHooks.isEnabled());
	}

}
