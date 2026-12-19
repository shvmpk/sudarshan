package com.shvmpk.sudarshan.integration.support;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Hooks used by integration tests to invoke the local Docker Compose stack.
 * Compose smoke tests stay disabled unless explicitly activated with the
 * {@code compose-smoke} Maven profile.
 */
public final class ComposeSmokeHooks {

	public static final String ENABLED_PROPERTY = "sudarshan.compose.smoke.enabled";

	public static final String COMPOSE_FILE_PROPERTY = "sudarshan.compose.file";

	public static final String PROJECT_NAME_PROPERTY = "sudarshan.compose.project-name";

	public static final String ROOT_PROPERTY = "sudarshan.root";

	public static final String DEFAULT_COMPOSE_FILE = "docker/docker-compose.yml";

	public static final String DEFAULT_PROJECT_NAME = "sudarshan-smoke";

	private ComposeSmokeHooks() {
	}

	/**
	 * Whether the Compose smoke hook is enabled.
	 *
	 * @return {@code true} when activated
	 */
	public static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROPERTY, "false"));
	}

	/**
	 * Resolves the repository root used to locate Compose assets.
	 *
	 * @return normalized absolute repository root
	 */
	public static Path projectRoot() {
		String configuredRoot = System.getProperty(ROOT_PROPERTY);
		Path root = (configuredRoot == null || configuredRoot.isBlank())
				? Path.of(System.getProperty("user.dir", "."))
				: Path.of(configuredRoot);
		return root.toAbsolutePath().normalize();
	}

	/**
	 * Resolves the configured Compose file relative to the project root when it is
	 * not absolute.
	 *
	 * @return normalized absolute Compose file path
	 */
	public static Path composeFile() {
		String configuredFile = System.getProperty(COMPOSE_FILE_PROPERTY, DEFAULT_COMPOSE_FILE);
		if (configuredFile == null || configuredFile.isBlank()) {
			configuredFile = DEFAULT_COMPOSE_FILE;
		}
		Path file = Path.of(configuredFile);
		return file.isAbsolute() ? file.normalize() : projectRoot().resolve(file).normalize();
	}

	/**
	 * Returns the Compose project name used for smoke runs.
	 *
	 * @return non-blank project name
	 */
	public static String projectName() {
		String projectName = System.getProperty(PROJECT_NAME_PROPERTY, DEFAULT_PROJECT_NAME);
		return (projectName == null || projectName.isBlank()) ? DEFAULT_PROJECT_NAME : projectName.trim();
	}

	/**
	 * Builds the deterministic {@code docker compose} command for an argument
	 * list.
	 *
	 * @param arguments Compose subcommand and arguments
	 * @return immutable command tokens
	 */
	public static List<String> composeCommand(String... arguments) {
		List<String> command = new ArrayList<>();
		command.add("docker");
		command.add("compose");
		command.add("-f");
		command.add(composeFile().toString());
		command.add("-p");
		command.add(projectName());
		for (String argument : arguments) {
			command.add(Objects.requireNonNull(argument, "compose argument must not be null"));
		}
		return List.copyOf(command);
	}

	/**
	 * Executes {@code docker compose} with the given arguments in the repository
	 * root using the configured Compose file and project name.
	 *
	 * @param arguments Compose subcommand and arguments
	 * @return exit code and combined output
	 */
	public static ProcessResult runCompose(String... arguments) {
		List<String> command = composeCommand(arguments);
		try {
			Process process = new ProcessBuilder(command)
				.directory(projectRoot().toFile())
				.redirectErrorStream(true)
				.start();
			String output;
			try (InputStream input = process.getInputStream()) {
				output = new String(input.readAllBytes(), StandardCharsets.UTF_8);
			}
			int exitCode = process.waitFor();
			return new ProcessResult(exitCode, output);
		}
		catch (IOException ex) {
			throw new IllegalStateException(
					"Unable to execute docker compose; ensure Docker Compose is installed and available on PATH", ex);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while executing the docker compose smoke hook", ex);
		}
	}

	/**
	 * Result of a Compose smoke command.
	 *
	 * @param exitCode process exit code
	 * @param output combined standard output and error
	 */
	public record ProcessResult(int exitCode, String output) {

		public boolean succeeded() {
			return this.exitCode == 0;
		}

	}

}
