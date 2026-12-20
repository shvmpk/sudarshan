package com.shvmpk.sudarshan.integration.architecture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Architecture and dependency boundary checks derived from the approved
 * multi-module dependency rules. Runs as a unit test and needs no Docker.
 */
class ArchitectureDependencyTest {

	private static final Path ROOT = resolveRoot();

	private static final String GROUP_ID = "com.shvmpk.sudarshan";

	private static final Set<String> MODULE_NAMES = Set.of(
			"security-core",
			"security-authentication",
			"security-authorization",
			"security-abac",
			"security-policy",
			"security-multitenancy",
			"security-keycloak",
			"security-audit",
			"security-exceptions",
			"security-spring-boot-autoconfigure",
			"security-spring-boot-starter",
			"security-example-app",
			"security-integration-tests");

	private static final Set<String> OPTIONAL_MODULES = Set.of(
			"security-authorization",
			"security-abac",
			"security-policy",
			"security-multitenancy",
			"security-audit");

	private static final Set<String> BASIC_MODULES = Set.of(
			"security-core",
			"security-authentication",
			"security-keycloak",
			"security-exceptions");

	private static final Set<String> BASIC_ONLY_RUNTIME_MODULES = Set.of(
			"security-core",
			"security-authentication",
			"security-keycloak",
			"security-exceptions",
			"security-spring-boot-autoconfigure",
			"security-spring-boot-starter");

	@Test
	void reactorDeclaresExactlyTheThirteenApprovedModules() {
		List<String> modules = declaredModules();

		assertEquals(13, modules.size(), () -> "unexpected module count: " + modules);
		assertEquals(13, new LinkedHashSet<>(modules).size(), "duplicate module declarations");
		assertEquals(MODULE_NAMES, Set.copyOf(modules));
		for (String module : modules) {
			Document modulePom = parse(modulePom(module));
			Element project = modulePom.getDocumentElement();
			Element parent = firstChild(project, "parent");
			assertEquals(module, childText(project, "artifactId"),
					() -> module + " directory and artifactId differ");
			String effectiveGroupId = childText(project, "groupId");
			if (effectiveGroupId == null) {
				effectiveGroupId = childText(parent, "groupId");
			}
			assertEquals(GROUP_ID, effectiveGroupId, () -> module + " must use groupId " + GROUP_ID);
			assertEquals("sudarshan-parent", childText(parent, "artifactId"));
		}
	}

	@Test
	void moduleDependencyGraphMatchesApprovedBoundariesAndHasNoCycles() {
		Map<String, Set<String>> actual = internalDependencyGraph();

		Map<String, Set<String>> expected = new LinkedHashMap<>();
		expected.put("security-core", Set.of());
		expected.put("security-authentication", Set.of("security-core"));
		expected.put("security-authorization", Set.of("security-core"));
		expected.put("security-abac", Set.of("security-core"));
		expected.put("security-policy", Set.of("security-core"));
		expected.put("security-multitenancy", Set.of("security-core"));
		expected.put("security-keycloak", Set.of("security-core", "security-authentication"));
		expected.put("security-audit", Set.of("security-core"));
		expected.put("security-exceptions", Set.of("security-core"));
		expected.put("security-spring-boot-autoconfigure", Set.of("security-core", "security-authentication",
				"security-keycloak", "security-exceptions", "security-authorization", "security-abac",
				"security-policy", "security-multitenancy", "security-audit"));
		expected.put("security-spring-boot-starter", Set.of("security-core", "security-authentication",
				"security-authorization", "security-abac", "security-policy", "security-multitenancy",
				"security-keycloak", "security-audit", "security-exceptions",
				"security-spring-boot-autoconfigure"));
		expected.put("security-example-app", Set.of("security-spring-boot-starter"));
		expected.put("security-integration-tests",
				Set.of("security-spring-boot-starter", "security-example-app"));

		assertEquals(expected, actual);
		assertAcyclic(actual);
		for (String optionalModule : OPTIONAL_MODULES) {
			assertEquals(Set.of("security-core"), actual.get(optionalModule),
					() -> optionalModule + " may depend only on security-core among Sudarshan modules");
		}
		for (String basicModule : BASIC_MODULES) {
			assertTrue(actual.get(basicModule).stream().noneMatch(OPTIONAL_MODULES::contains),
					() -> basicModule + " must not depend on optional modules");
		}
	}

	@Test
	void basicOnlyDependencyGraphExcludesOptionalModulesAndHeavyLibrariesAndIsDocumented() throws IOException {
		Map<String, Set<String>> graph = internalRuntimeDependencyGraph();

		for (String optionalModule : OPTIONAL_MODULES) {
			assertTrue(graph.get("security-spring-boot-starter").contains(optionalModule),
					() -> optionalModule + " must remain a direct starter dependency so Maven exclusions remove it");
			for (String basicModule : BASIC_ONLY_RUNTIME_MODULES) {
				if ("security-spring-boot-starter".equals(basicModule)) {
					continue;
				}
				assertFalse(graph.get(basicModule).contains(optionalModule),
						() -> basicModule + " must not depend on optional module " + optionalModule);
			}
		}

		Set<String> basicClosure = new LinkedHashSet<>();
		Deque<String> pending = new ArrayDeque<>();
		pending.add("security-spring-boot-starter");
		while (!pending.isEmpty()) {
			String module = pending.removeFirst();
			if (!basicClosure.add(module)) {
				continue;
			}
			for (String dependency : graph.getOrDefault(module, Set.of())) {
				if (OPTIONAL_MODULES.contains(dependency)) {
					continue;
				}
				assertTrue(BASIC_ONLY_RUNTIME_MODULES.contains(dependency),
						() -> module + " introduces non-Basic dependency " + dependency);
				pending.addLast(dependency);
			}
		}
		assertEquals(BASIC_ONLY_RUNTIME_MODULES, basicClosure);

		Set<String> basicThirdPartyDependencies = new TreeSet<>();
		for (String module : BASIC_ONLY_RUNTIME_MODULES) {
			for (Dependency dependency : projectDependencies(module)) {
				if (GROUP_ID.equals(dependency.groupId())
						|| "test".equals(dependency.scope()) || dependency.optional()) {
					continue;
				}
				basicThirdPartyDependencies.add(dependency.groupId() + ":" + dependency.artifactId());
			}
		}
		assertEquals(Set.of(
				"org.springframework.boot:spring-boot-starter-security-oauth2-resource-server",
				"org.springframework.boot:spring-boot-starter-webmvc",
				"org.springframework.boot:spring-boot-autoconfigure",
				"org.springframework.boot:spring-boot-starter-validation",
				"tools.jackson.core:jackson-databind",
				"org.springframework.security:spring-security-web",
				"org.slf4j:slf4j-api",
				"jakarta.validation:jakarta.validation-api",
				"jakarta.servlet:jakarta.servlet-api"), basicThirdPartyDependencies,
				"Basic-only dependency graph must not include JPA, Flyway, PostgreSQL, Redis, OPA, Micrometer, or SpringDoc");

		String reference = Files.readString(ROOT.resolve("docs/Configuration-Reference.md"));
		assertTrue(reference.contains("### 5.1 Basic-only dependency graph"),
				"Basic-only dependency graph must be documented");
		for (String module : BASIC_ONLY_RUNTIME_MODULES) {
			assertTrue(reference.contains("`" + module + "`"),
					() -> "Basic dependency graph documentation is missing " + module);
		}
		for (String optionalModule : OPTIONAL_MODULES) {
			assertTrue(reference.contains("`" + optionalModule + "`"),
					() -> "Basic dependency graph documentation is missing excludable module " + optionalModule);
		}
		assertTrue(reference.contains("Maven exclusion") || reference.contains("<exclusions>"),
				"Basic-only dependency graph must document standard Maven exclusions");
	}

	@Test
	void autoconfigureOptionalModuleReferencesRemainOptional() {
		List<Dependency> dependencies = projectDependencies("security-spring-boot-autoconfigure");
		for (Dependency dependency : dependencies) {
			if (!GROUP_ID.equals(dependency.groupId())) {
				continue;
			}
			if (OPTIONAL_MODULES.contains(dependency.artifactId())) {
				assertTrue(dependency.optional(),
						() -> dependency.artifactId() + " must be an optional autoconfigure dependency");
			}
			if (BASIC_MODULES.contains(dependency.artifactId())) {
				assertFalse(dependency.optional(),
						() -> dependency.artifactId() + " is a Basic dependency and must remain transitive");
			}
		}
		assertEquals(OPTIONAL_MODULES, dependencies.stream()
			.filter(dependency -> GROUP_ID.equals(dependency.groupId()))
			.filter(Dependency::optional)
			.map(Dependency::artifactId)
			.collect(java.util.stream.Collectors.toSet()));
	}

	@Test
	void starterAndConsumerModulesOnlyDependOnAllowedInwardModules() {
		List<Dependency> starterDependencies = projectDependencies("security-spring-boot-starter");
		assertTrue(starterDependencies.stream().allMatch(dependency -> GROUP_ID.equals(dependency.groupId())),
				"starter must not declare third-party runtime dependencies directly");
		assertEquals(Set.of("security-core", "security-authentication", "security-authorization", "security-abac",
				"security-policy", "security-multitenancy", "security-keycloak", "security-audit",
				"security-exceptions", "security-spring-boot-autoconfigure"),
				starterDependencies.stream().map(Dependency::artifactId).collect(java.util.stream.Collectors.toSet()));

		List<Dependency> exampleDependencies = projectDependencies("security-example-app");
		Set<String> exampleInternal = exampleDependencies.stream()
			.filter(dependency -> GROUP_ID.equals(dependency.groupId()))
			.map(Dependency::artifactId)
			.collect(java.util.stream.Collectors.toSet());
		assertEquals(Set.of("security-spring-boot-starter"), exampleInternal);
		assertEquals("compile", exampleDependencies.stream()
			.filter(dependency -> "security-spring-boot-starter".equals(dependency.artifactId()))
			.findFirst()
			.orElseThrow()
			.scope());

		List<Dependency> integrationDependencies = projectDependencies("security-integration-tests");
		List<Dependency> integrationInternal = integrationDependencies.stream()
			.filter(dependency -> GROUP_ID.equals(dependency.groupId()))
			.toList();
		assertEquals(Set.of("security-spring-boot-starter", "security-example-app"),
				integrationInternal.stream().map(Dependency::artifactId).collect(java.util.stream.Collectors.toSet()));
		for (Dependency dependency : integrationInternal) {
			assertEquals("test", dependency.scope(),
					() -> dependency.artifactId() + " must stay test-scoped in integration tests");
		}
	}

	@Test
	void forbiddenProductionDependenciesAreNotDeclaredAndTestcontainersKeycloakStaysTestScoped() {
		List<Path> poms = new ArrayList<>();
		poms.add(ROOT.resolve("pom.xml"));
		for (String module : declaredModules()) {
			poms.add(modulePom(module));
		}
		for (Path pom : poms) {
			Document document = parse(pom);
			NodeList dependencies = document.getElementsByTagName("dependency");
			for (int i = 0; i < dependencies.getLength(); i++) {
				Element dependency = (Element) dependencies.item(i);
				String groupId = childText(dependency, "groupId");
				String artifactId = childText(dependency, "artifactId");
				assertFalse(isForbidden(groupId, artifactId),
						() -> pom + " declares forbidden dependency " + groupId + ":" + artifactId);
			}
		}

		List<Dependency> integrationDependencies = projectDependencies("security-integration-tests");
		List<Dependency> keycloakContainers = integrationDependencies.stream()
			.filter(dependency -> "testcontainers-keycloak".equals(dependency.artifactId()))
			.toList();
		assertEquals(1, keycloakContainers.size());
		assertEquals("com.github.dasniko", keycloakContainers.get(0).groupId());
		assertEquals("test", keycloakContainers.get(0).scope());
		for (String module : MODULE_NAMES) {
			if ("security-integration-tests".equals(module)) {
				continue;
			}
			assertTrue(projectDependencies(module).stream()
				.noneMatch(dependency -> "testcontainers-keycloak".equals(dependency.artifactId())),
					() -> "testcontainers-keycloak must be confined to security-integration-tests");
		}

		Document root = parse(ROOT.resolve("pom.xml"));
		Element dependencyManagement = firstChild(root.getDocumentElement(), "dependencyManagement");
		assertNotNull(dependencyManagement);
		Element managedDependencies = firstChild(dependencyManagement, "dependencies");
		List<Element> managed = childElements(managedDependencies, "dependency");
		assertTrue(managed.stream().anyMatch(dependency -> "com.github.dasniko".equals(childText(dependency, "groupId"))
				&& "testcontainers-keycloak".equals(childText(dependency, "artifactId"))
				&& "${testcontainers-keycloak.version}".equals(childText(dependency, "version"))));
		assertEquals("4.4.1", rootProperty(root, "testcontainers-keycloak.version"));
	}

	@Test
	void integrationTestPomDeclaresTheApprovedTestingStack() {
		Set<String> testDependencies = projectDependencies("security-integration-tests").stream()
			.filter(dependency -> "test".equals(dependency.scope()))
			.map(dependency -> dependency.groupId() + ":" + dependency.artifactId())
			.collect(java.util.stream.Collectors.toSet());

		assertTrue(testDependencies.containsAll(Set.of(
				"org.springframework.boot:spring-boot-starter-test",
				"org.junit.jupiter:junit-jupiter",
				"org.mockito:mockito-core",
				"org.awaitility:awaitility",
				"org.testcontainers:testcontainers-junit-jupiter",
				"org.testcontainers:testcontainers-postgresql",
				"com.github.dasniko:testcontainers-keycloak")),
				() -> "missing testing dependencies: " + testDependencies);
	}

	@Test
	void rootPomConfiguresUnitIntegrationSplitComposeHookSbomAndVulnerabilityScan() {
		Document root = parse(ROOT.resolve("pom.xml"));
		Element project = root.getDocumentElement();
		Element build = firstChild(project, "build");
		assertNotNull(build);
		Element plugins = firstChild(build, "plugins");
		assertNotNull(plugins);

		Element surefire = findPlugin(plugins, "maven-surefire-plugin");
		assertNotNull(surefire, "surefire plugin must be configured at root");
		assertEquals("integration", childText(firstChild(surefire, "configuration"), "excludedGroups"));
		Element surefireExcludes = firstChild(firstChild(surefire, "configuration"), "excludes");
		Set<String> surefireExcludeValues = childElements(surefireExcludes, "exclude").stream()
			.map(Element::getTextContent)
			.map(String::trim)
			.collect(java.util.stream.Collectors.toSet());
		assertTrue(surefireExcludeValues.containsAll(Set.of("**/*IT.java", "**/*ITCase.java")));
		assertFalse(surefireExcludeValues.contains("**/*IntegrationTest.java"),
				"untagged SpringApplication IntegrationTest classes stay in the unit suite; @Tag(\"integration\") excludes real ITs");
		Element surefireSystemProperties = firstChild(firstChild(surefire, "configuration"),
				"systemPropertyVariables");
		assertEquals("${maven.multiModuleProjectDirectory}", childText(surefireSystemProperties, "sudarshan.root"));
		assertEquals("${sudarshan.compose.smoke.enabled}",
				childText(surefireSystemProperties, "sudarshan.compose.smoke.enabled"));

		Element failsafe = findPlugin(plugins, "maven-failsafe-plugin");
		assertNotNull(failsafe, "failsafe plugin must be configured at root");
		Element failsafeConfiguration = firstChild(failsafe, "configuration");
		assertEquals("integration", childText(failsafeConfiguration, "groups"));
		Set<String> failsafeIncludes = childElements(firstChild(failsafeConfiguration, "includes"), "include").stream()
			.map(Element::getTextContent)
			.map(String::trim)
			.collect(java.util.stream.Collectors.toSet());
		assertTrue(failsafeIncludes.containsAll(Set.of("**/*IT.java", "**/*IntegrationTest.java")));
		assertEquals("${maven.multiModuleProjectDirectory}",
				childText(firstChild(failsafeConfiguration, "systemPropertyVariables"), "sudarshan.root"));
		Set<String> failsafeGoals = executionGoals(failsafe);
		assertTrue(failsafeGoals.containsAll(Set.of("integration-test", "verify")));

		Element jacoco = findPlugin(plugins, "jacoco-maven-plugin");
		assertNotNull(jacoco, "JaCoCo coverage plugin must be configured at root");
		assertTrue(executionGoals(jacoco).containsAll(Set.of("prepare-agent", "report")));
		assertTrue(hasExecution(jacoco, "report", "verify"));
		Element pluginManagement = firstChild(build, "pluginManagement");
		Element managedPlugins = firstChild(pluginManagement, "plugins");
		Element managedJacoco = findPlugin(managedPlugins, "jacoco-maven-plugin");
		assertNotNull(managedJacoco);
		assertEquals("${jacoco.version}", childText(managedJacoco, "version"));
		assertEquals("0.8.16", rootProperty(root, "jacoco.version"));
		Element managedInvoker = findPlugin(managedPlugins, "maven-invoker-plugin");
		assertNotNull(managedInvoker, "Maven Invoker plugin must be managed at root");

		Element cyclonedx = findPlugin(plugins, "cyclonedx-maven-plugin");
		assertNotNull(cyclonedx, "CycloneDX SBOM plugin must be configured at root");
		assertEquals("false", childText(cyclonedx, "inherited"));
		assertTrue(executionGoals(cyclonedx).contains("makeAggregateBom"));
		Element sbomExecution = executionForGoal(cyclonedx, "makeAggregateBom");
		assertNotNull(sbomExecution, "CycloneDX must bind makeAggregateBom");
		assertEquals("package", childText(sbomExecution, "phase"));
		Element sbomConfiguration = firstChild(sbomExecution, "configuration");
		assertNotNull(sbomConfiguration);
		assertEquals("all", childText(sbomConfiguration, "outputFormat"));
		assertEquals("bom", childText(sbomConfiguration, "outputName"));
		assertEquals("${project.build.directory}", childText(sbomConfiguration, "outputDirectory"));

		Element securityScan = findProfile(project, "security-scan");
		assertNotNull(securityScan, "security-scan profile must exist");
		Element dependencyCheck = findPlugin(firstChild(firstChild(securityScan, "build"), "plugins"),
				"dependency-check-maven");
		assertNotNull(dependencyCheck, "OWASP Dependency-Check must be configured in security-scan");
		assertEquals("false", childText(dependencyCheck, "inherited"));
		assertTrue(executionGoals(dependencyCheck).contains("aggregate"));
		Element dependencyCheckConfiguration = firstChild(dependencyCheck, "configuration");
		assertEquals("7", childText(dependencyCheckConfiguration, "failBuildOnCVSS"));
		assertEquals("NVD_API_KEY", childText(dependencyCheckConfiguration, "nvdApiKeyEnvironmentVariable"));
		Set<String> formats = childElements(firstChild(dependencyCheckConfiguration, "formats"), "format").stream()
			.map(Element::getTextContent)
			.map(String::trim)
			.collect(java.util.stream.Collectors.toSet());
		assertEquals(Set.of("HTML", "JSON"), formats);
		Element managedDependencyCheck = findPlugin(managedPlugins, "dependency-check-maven");
		assertNotNull(managedDependencyCheck);
		assertEquals("${dependency-check.version}", childText(managedDependencyCheck, "version"));
		assertEquals("13.1.0", rootProperty(root, "dependency-check.version"));

		Element composeSmoke = findProfile(project, "compose-smoke");
		assertNotNull(composeSmoke, "compose-smoke profile must exist");
		assertEquals("true", childText(firstChild(composeSmoke, "properties"), "sudarshan.compose.smoke.enabled"));
		assertNull(findProfile(project, "nonexistent-profile"));
	}

	private static Path resolveRoot() {
		String configured = System.getProperty("sudarshan.root");
		if (configured != null && !configured.isBlank()) {
			Path configuredRoot = Path.of(configured).toAbsolutePath().normalize();
			if (Files.isRegularFile(configuredRoot.resolve("pom.xml"))) {
				return configuredRoot;
			}
		}
		Path current = Path.of("").toAbsolutePath().normalize();
		while (current != null) {
			if (Files.isRegularFile(current.resolve("pom.xml"))
					&& Files.isDirectory(current.resolve("security-core"))) {
				return current;
			}
			current = current.getParent();
		}
		throw new IllegalStateException("Unable to locate the Sudarshan reactor root");
	}

	private static Path modulePom(String module) {
		return ROOT.resolve(module).resolve("pom.xml");
	}

	private static Document parse(Path pom) {
		try {
			DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
			factory.setNamespaceAware(false);
			factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
			factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
			factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
			factory.setXIncludeAware(false);
			factory.setExpandEntityReferences(false);
			return factory.newDocumentBuilder().parse(pom.toFile());
		}
		catch (Exception ex) {
			throw new IllegalStateException("Unable to parse POM " + pom, ex);
		}
	}

	private static List<String> declaredModules() {
		Document root = parse(ROOT.resolve("pom.xml"));
		Element modules = firstChild(root.getDocumentElement(), "modules");
		assertNotNull(modules, "root pom must declare modules");
		return childElements(modules, "module").stream()
			.map(Element::getTextContent)
			.map(String::trim)
			.toList();
	}

	private static List<Dependency> projectDependencies(String module) {
		Document pom = parse(modulePom(module));
		Element dependencies = firstChild(pom.getDocumentElement(), "dependencies");
		if (dependencies == null) {
			return List.of();
		}
		List<Dependency> result = new ArrayList<>();
		for (Element dependency : childElements(dependencies, "dependency")) {
			result.add(toDependency(dependency));
		}
		return result;
	}

	private static Dependency toDependency(Element element) {
		String groupId = Objects.requireNonNullElse(childText(element, "groupId"), "");
		String artifactId = Objects.requireNonNullElse(childText(element, "artifactId"), "");
		String scope = Objects.requireNonNullElse(childText(element, "scope"), "compile");
		boolean optional = Boolean.parseBoolean(Objects.requireNonNullElse(childText(element, "optional"), "false"));
		return new Dependency(groupId, artifactId, scope, optional);
	}

	private static Map<String, Set<String>> internalDependencyGraph() {
		return internalDependencyGraph(false);
	}

	private static Map<String, Set<String>> internalRuntimeDependencyGraph() {
		return internalDependencyGraph(true);
	}

	private static Map<String, Set<String>> internalDependencyGraph(boolean ignoreOptionalDependencies) {
		Map<String, Set<String>> graph = new LinkedHashMap<>();
		for (String module : declaredModules()) {
			Set<String> internalDependencies = new LinkedHashSet<>();
			for (Dependency dependency : projectDependencies(module)) {
				if (ignoreOptionalDependencies && dependency.optional()) {
					continue;
				}
				if (GROUP_ID.equals(dependency.groupId())) {
					assertTrue(MODULE_NAMES.contains(dependency.artifactId()),
							() -> module + " depends on unknown module " + dependency.artifactId());
					internalDependencies.add(dependency.artifactId());
				}
			}
			graph.put(module, internalDependencies);
		}
		return graph;
	}

	private static void assertAcyclic(Map<String, Set<String>> graph) {
		Map<String, Integer> state = new HashMap<>();
		for (String module : graph.keySet()) {
			assertNoCycle(module, graph, state, new ArrayDeque<>());
		}
	}

	private static void assertNoCycle(String module, Map<String, Set<String>> graph, Map<String, Integer> state,
			Deque<String> path) {
		Integer currentState = state.get(module);
		if (currentState != null) {
			if (currentState == 1) {
				throw new AssertionError("Circular module dependency detected: " + path + " -> " + module);
			}
			return;
		}
		state.put(module, 1);
		path.addLast(module);
		for (String dependency : graph.getOrDefault(module, Set.of())) {
			assertNoCycle(dependency, graph, state, path);
		}
		path.removeLast();
		state.put(module, 2);
	}

	private static boolean isForbidden(String groupId, String artifactId) {
		if (groupId == null || artifactId == null) {
			return false;
		}
		if ("org.projectlombok".equals(groupId) && "lombok".equals(artifactId)) {
			return true;
		}
		if ("com.h2database".equals(groupId) && "h2".equals(artifactId)) {
			return true;
		}
		if (groupId.startsWith("org.mapstruct.") || "org.mapstruct".equals(groupId)) {
			return true;
		}
		if (groupId.startsWith("org.springframework.cloud")) {
			return true;
		}
		if (groupId.startsWith("io.jsonwebtoken")) {
			return true;
		}
		if (groupId.startsWith("com.bisnode.opa")) {
			return true;
		}
		if (groupId.startsWith("com.nimbusds")) {
			return true;
		}
		if ("org.keycloak".equals(groupId) && Set.of("keycloak-admin-client", "keycloak-spring-security-adapter",
				"keycloak-spring-boot-adapter", "keycloak-spring-boot-starter").contains(artifactId)) {
			return true;
		}
		return false;
	}

	private static Set<String> executionGoals(Element plugin) {
		Set<String> goals = new LinkedHashSet<>();
		Element executions = firstChild(plugin, "executions");
		if (executions == null) {
			return goals;
		}
		for (Element execution : childElements(executions, "execution")) {
			Element goalsElement = firstChild(execution, "goals");
			if (goalsElement == null) {
				continue;
			}
			for (Element goal : childElements(goalsElement, "goal")) {
				goals.add(goal.getTextContent().trim());
			}
		}
		return goals;
	}

	private static Element executionForGoal(Element plugin, String goal) {
		Element executions = firstChild(plugin, "executions");
		if (executions == null) {
			return null;
		}
		for (Element execution : childElements(executions, "execution")) {
			Element goals = firstChild(execution, "goals");
			if (goals != null && childElements(goals, "goal").stream()
				.anyMatch(element -> goal.equals(element.getTextContent().trim()))) {
				return execution;
			}
		}
		return null;
	}

	private static boolean hasExecution(Element plugin, String goal, String phase) {
		Element executions = firstChild(plugin, "executions");
		if (executions == null) {
			return false;
		}
		for (Element execution : childElements(executions, "execution")) {
			if (!phase.equals(childText(execution, "phase"))) {
				continue;
			}
			Element goals = firstChild(execution, "goals");
			if (goals != null && childElements(goals, "goal").stream()
				.anyMatch(element -> goal.equals(element.getTextContent().trim()))) {
				return true;
			}
		}
		return false;
	}

	private static Element findPlugin(Element plugins, String artifactId) {
		if (plugins == null) {
			return null;
		}
		for (Element plugin : childElements(plugins, "plugin")) {
			if (artifactId.equals(childText(plugin, "artifactId"))) {
				return plugin;
			}
		}
		return null;
	}

	private static Element findProfile(Element project, String profileId) {
		Element profiles = firstChild(project, "profiles");
		if (profiles == null) {
			return null;
		}
		for (Element profile : childElements(profiles, "profile")) {
			if (profileId.equals(childText(profile, "id"))) {
				return profile;
			}
		}
		return null;
	}

	private static String rootProperty(Document root, String name) {
		Element properties = firstChild(root.getDocumentElement(), "properties");
		return properties == null ? null : childText(properties, name);
	}

	private static Element firstChild(Element parent, String name) {
		if (parent == null) {
			return null;
		}
		for (Element child : childElements(parent, name)) {
			return child;
		}
		return null;
	}

	private static List<Element> childElements(Element parent, String name) {
		if (parent == null) {
			return List.of();
		}
		List<Element> children = new ArrayList<>();
		NodeList nodes = parent.getChildNodes();
		for (int i = 0; i < nodes.getLength(); i++) {
			Node node = nodes.item(i);
			if (node instanceof Element element && element.getTagName().equals(name)) {
				children.add(element);
			}
		}
		return children;
	}

	private static String childText(Element parent, String name) {
		Element child = firstChild(parent, name);
		return child == null ? null : child.getTextContent().trim();
	}

	private record Dependency(String groupId, String artifactId, String scope, boolean optional) {
	}

}
