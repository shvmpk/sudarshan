package com.shvmpk.sudarshan.integration;

import java.nio.file.Files;
import java.nio.file.Path;

import com.shvmpk.sudarshan.integration.support.ComposeSmokeHooks;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Compose smoke hook. It stays skipped until the Compose stack exists and the
 * {@code compose-smoke} profile is activated.
 */
@Tag("integration")
class ComposeSmokeIT {

	@Test
	void composeConfigurationValidatesWhenTheHookIsEnabled() {
		assumeTrue(ComposeSmokeHooks.isEnabled(),
				"Enable the Docker Compose smoke hook with the compose-smoke Maven profile");
		Path composeFile = ComposeSmokeHooks.composeFile();
		assertTrue(Files.isRegularFile(composeFile), () -> "Missing Compose file: " + composeFile);
		ComposeSmokeHooks.ProcessResult result = ComposeSmokeHooks.runCompose("config", "--quiet");
		assertEquals(0, result.exitCode(), () -> "docker compose config failed: " + result.output());
	}

}
