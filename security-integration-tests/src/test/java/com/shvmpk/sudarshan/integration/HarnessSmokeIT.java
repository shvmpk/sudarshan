package com.shvmpk.sudarshan.integration;

import java.util.Arrays;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.util.ClassUtils;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration-profile smoke test proving the Failsafe/tagged-integration
 * wiring and Testcontainers test dependencies are on the test classpath.
 */
@Tag("integration")
class HarnessSmokeIT {

	private static final ClassLoader TEST_CLASS_LOADER = HarnessSmokeIT.class.getClassLoader();

	@Test
	void testcontainersDependenciesArePresentForIntegrationSuites() {
		assertNotNull(load("org.testcontainers.DockerClientFactory"));
		assertNotNull(load("org.testcontainers.containers.GenericContainer"));
		assertNotNull(load("org.testcontainers.junit.jupiter.Testcontainers"));
		assertNotNull(load("org.testcontainers.postgresql.PostgreSQLContainer"));
		assertNotNull(load("dasniko.testcontainers.keycloak.KeycloakContainer"));
	}

	@Test
	void harnessIntegrationClassCarriesTheIntegrationTag() {
		Tag tag = HarnessSmokeIT.class.getAnnotation(Tag.class);
		assertNotNull(tag);
		assertTrue(Arrays.asList(tag.value()).contains("integration"));
	}

	private static Class<?> load(String className) {
		assertTrue(ClassUtils.isPresent(className, TEST_CLASS_LOADER), () -> "missing class " + className);
		try {
			return Class.forName(className, false, TEST_CLASS_LOADER);
		}
		catch (ClassNotFoundException ex) {
			throw new AssertionError("missing class " + className, ex);
		}
	}

}
