package com.shvmpk.sudarshan.integration.support;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the Compose smoke hook builds deterministic commands and resolves
 * its default assets without invoking Docker.
 */
class ComposeSmokeHooksTest {

	@Test
	void defaultsAreDisabledAndResolveComposeFileUnderProjectRoot(@TempDir Path projectRoot) {
		withProperty(ComposeSmokeHooks.ENABLED_PROPERTY, null, () -> {
			withProperty(ComposeSmokeHooks.ROOT_PROPERTY, projectRoot.toString(), () -> {
				withProperty(ComposeSmokeHooks.COMPOSE_FILE_PROPERTY, null, () -> {
					assertFalse(ComposeSmokeHooks.isEnabled());
					assertEquals(projectRoot.toAbsolutePath().normalize(), ComposeSmokeHooks.projectRoot());
					assertEquals(projectRoot.resolve("docker/docker-compose.yml").toAbsolutePath().normalize(),
							ComposeSmokeHooks.composeFile());
				});
			});
		});
	}

	@Test
	void buildsDockerComposeCommandFromConfiguredProperties(@TempDir Path projectRoot) {
		withProperty(ComposeSmokeHooks.ENABLED_PROPERTY, "true", () -> {
			withProperty(ComposeSmokeHooks.ROOT_PROPERTY, projectRoot.toString(), () -> {
				withProperty(ComposeSmokeHooks.COMPOSE_FILE_PROPERTY, "deploy/compose.yaml", () -> {
					withProperty(ComposeSmokeHooks.PROJECT_NAME_PROPERTY, "sudarshan-ci", () -> {
						Path composeFile = projectRoot.resolve("deploy/compose.yaml").toAbsolutePath().normalize();
						assertTrue(ComposeSmokeHooks.isEnabled());
						assertEquals(List.of("docker", "compose", "-f", composeFile.toString(), "-p", "sudarshan-ci",
								"config", "--quiet"), ComposeSmokeHooks.composeCommand("config", "--quiet"));
					});
				});
			});
		});
	}

	@Test
	void blankValuesFallBackToDocumentedDefaults(@TempDir Path projectRoot) {
		withProperty(ComposeSmokeHooks.ROOT_PROPERTY, projectRoot.toString(), () -> {
			withProperty(ComposeSmokeHooks.COMPOSE_FILE_PROPERTY, " ", () -> {
				withProperty(ComposeSmokeHooks.PROJECT_NAME_PROPERTY, "", () -> {
					assertEquals(projectRoot.resolve("docker/docker-compose.yml").toAbsolutePath().normalize(),
							ComposeSmokeHooks.composeFile());
					assertEquals("sudarshan-smoke", ComposeSmokeHooks.projectName());
					assertFalse(ComposeSmokeHooks.composeCommand().isEmpty());
				});
			});
		});
	}

	private static void withProperty(String key, String value, Runnable action) {
		String previous = System.getProperty(key);
		try {
			if (value == null) {
				System.clearProperty(key);
			}
			else {
				System.setProperty(key, value);
			}
			action.run();
		}
		finally {
			if (previous == null) {
				System.clearProperty(key);
			}
			else {
				System.setProperty(key, previous);
			}
		}
	}

}
