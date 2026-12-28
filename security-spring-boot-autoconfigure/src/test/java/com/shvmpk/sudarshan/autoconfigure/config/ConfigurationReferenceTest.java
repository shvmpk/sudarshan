package com.shvmpk.sudarshan.autoconfigure.config;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the tracked configuration reference documents every property, preset mapping,
 * and startup validation rule with sanitized messages.
 */
class ConfigurationReferenceTest {

	@Test
	void documentedPropertyTableIsComplete() {
		String reference = ConfigurationTestSupport.readConfigurationReference();
		List<String> propertyNames = ConfigurationTestSupport.documentedPropertyTableNames(reference);
		Map<String, ConfigurationTestSupport.PropertyRow> rows = ConfigurationTestSupport
			.documentedPropertyRows(reference);

		assertEquals(59, propertyNames.size());
		assertEquals(59, rows.size());
		assertEquals(new TreeSet<>(propertyNames), new TreeSet<>(rows.keySet()));
		assertTrue(rows.keySet().stream().allMatch(name -> name.startsWith("enterprise.security.")));
	}

	@Test
	void referenceContainsNoPlanningPhaseOrSectionMarkers() {
		String reference = ConfigurationTestSupport.readConfigurationReference();
		assertTrue(!reference.contains("§"), "configuration reference must not use plan section symbols");
		assertTrue(!reference.contains("Development-Plan.md"),
				"configuration reference must not link the ignored planning file");
		assertTrue(!Pattern.compile("\\bT\\d+\\.\\d+\\b").matcher(reference).find(),
				"configuration reference must not mention implementation task IDs");
	}

	@Test
	void presetFeatureMatrixMatchesApprovedMappings() {
		String reference = ConfigurationTestSupport.readConfigurationReference();
		assertTrue(reference.contains("## 4. Preset Feature-Flag Matrix"));
		String section = ConfigurationTestSupport.section(reference, "## 4. Preset Feature-Flag Matrix",
				"## 5. Feature and Module Dependencies");

		Map<String, Map<String, String>> expected = new LinkedHashMap<>();
		putPreset(expected, "enterprise.security.enabled", "true", "true", "true");
		putPreset(expected, "enterprise.security.provider.type", "keycloak", "keycloak", "keycloak");
		putPreset(expected, "enterprise.security.authentication.oauth2.enabled", "true", "true", "true");
		putPreset(expected, "enterprise.security.authentication.oidc.enabled", "true", "true", "true");
		putPreset(expected, "enterprise.security.jwt.validate-issuer", "true", "true", "true");
		putPreset(expected, "enterprise.security.jwt.validate-audience", "true", "true", "true");
		putPreset(expected, "enterprise.security.cors.enabled", "true", "true", "true");
		putPreset(expected, "enterprise.security.authorization.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.authorization.rbac.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.authorization.groups.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.authorization.permissions.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.authorization.annotations.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.authorization.abac.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.identity-management.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.audit.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.audit.persistent", "false", "true", "true");
		putPreset(expected, "enterprise.security.audit.async", "false", "true", "true");
		putPreset(expected, "enterprise.security.observability.metrics.enabled", "false", "true", "true");
		putPreset(expected, "enterprise.security.observability.tracing.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.mfa.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.authentication.sso.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.authentication.federation.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.policy.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.multitenancy.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.integrations.opa.enabled", "false", "false", "true");
		putPreset(expected, "enterprise.security.integrations.redis.enabled", "false", "false", "true");

		Matcher matcher = Pattern
			.compile("(?m)^\\| `(enterprise\\.security\\.[^`]+)` \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\|$")
			.matcher(section);
		Map<String, Map<String, String>> documented = new LinkedHashMap<>();
		while (matcher.find()) {
			Map<String, String> values = new LinkedHashMap<>();
			values.put("Basic", normalizePresetCell(matcher.group(2)));
			values.put("Advanced", normalizePresetCell(matcher.group(3)));
			values.put("Enterprise", normalizePresetCell(matcher.group(4)));
			documented.put(matcher.group(1), values);
		}

		assertEquals(expected.keySet(), documented.keySet());
		expected.forEach((property, presets) -> assertEquals(presets, documented.get(property),
				() -> "preset mapping mismatch for " + property));
	}

	@Test
	void validationMatrixDocumentsEveryRuleAndSanitizedMessage() throws Exception {
		String reference = ConfigurationTestSupport.readConfigurationReference();
		String validationSection = ConfigurationTestSupport.section(reference, "## 6. Startup Validation Matrix",
				"## 7. Example Configurations");

		Matcher ruleMatcher = Pattern.compile("(?m)^\\| R(\\d+) \\|").matcher(validationSection);
		Set<Integer> ruleIds = new TreeSet<>();
		while (ruleMatcher.find()) {
			ruleIds.add(Integer.parseInt(ruleMatcher.group(1)));
		}
		Set<Integer> expectedIds = new TreeSet<>();
		for (int id = 1; id <= 22; id++) {
			expectedIds.add(id);
		}
		assertEquals(expectedIds, ruleIds, "every startup validation rule must be documented with an ID");

		for (Field field : ValidationMessages.class.getDeclaredFields()) {
			if (Modifier.isStatic(field.getModifiers()) && field.getType().equals(String.class)) {
				field.setAccessible(true);
				String message = (String) field.get(null);
				assertTrue(reference.contains(message),
						() -> "configuration reference is missing sanitized message from " + field.getName() + ": "
								+ message);
			}
		}

		for (String requiredFragment : List.of(
				"enterprise.security.authorization.rbac.enabled=true requires enterprise.security.authorization.enabled=true",
				"enterprise.security.authorization.abac.enabled=true requires enterprise.security.authorization.enabled=true",
				"Authorization annotation {annotation} on {methodOrClass} requires feature {feature}",
				"enterprise.security.policy.provider=opa requires enterprise.security.policy.enabled=true and enterprise.security.integrations.opa.enabled=true",
				"enterprise.security.policy.provider=custom requires a custom PolicyEngine bean",
				"enterprise.security.audit.persistent=true requires enterprise.security.audit.enabled=true",
				"enterprise.security.audit.persistent=true requires a configured datasource/store",
				"enterprise.security.audit.async=true requires enterprise.security.audit.enabled=true",
				"{feature} cannot start because {property}=true requires module {module} and class {className}, which are absent from the classpath")) {
			assertTrue(validationSection.contains(requiredFragment),
					() -> "validation matrix missing sanitized rule: " + requiredFragment);
		}
	}

	private static void putPreset(Map<String, Map<String, String>> expected, String property, String basic,
			String advanced, String enterprise) {
		Map<String, String> presets = new LinkedHashMap<>();
		presets.put("Basic", basic);
		presets.put("Advanced", advanced);
		presets.put("Enterprise", enterprise);
		expected.put(property, presets);
	}

	private static String normalizePresetCell(String cell) {
		return cell.replace("`", "").replace("(locked)", "").trim();
	}

}
