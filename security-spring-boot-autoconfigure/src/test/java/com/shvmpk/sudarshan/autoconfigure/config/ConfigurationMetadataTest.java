package com.shvmpk.sudarshan.autoconfigure.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.json.JsonParser;
import org.springframework.boot.json.JsonParserFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies generated Spring configuration metadata covers every property in the tracked
 * configuration reference and every typed feature property class.
 */
class ConfigurationMetadataTest {

	private static final JsonParser JSON_PARSER = JsonParserFactory.getJsonParser();

	@Test
	@SuppressWarnings("unchecked")
	void generatedMetadataCoversEveryDocumentedPropertyAndDefault() throws Exception {
		String reference = ConfigurationTestSupport.readConfigurationReference();
		Map<String, ConfigurationTestSupport.PropertyRow> documented = ConfigurationTestSupport
			.documentedPropertyRows(reference);
		assertEquals(59, documented.size(), "configuration reference property table must list all 59 properties");

		Map<String, Object> metadata = JSON_PARSER.parseMap(readMetadataResource());
		List<Map<String, Object>> metadataProperties = (List<Map<String, Object>>) metadata.get("properties");
		assertNotNull(metadataProperties, "generated metadata must contain properties");

		Map<String, Map<String, Object>> metadataByName = new LinkedHashMap<>();
		for (Map<String, Object> property : metadataProperties) {
			String name = (String) property.get("name");
			assertNotNull(name);
			assertTrue(metadataByName.put(name, property) == null, "duplicate metadata property: " + name);
		}
		assertEquals(documented.keySet(), metadataByName.keySet(),
				"generated metadata and tracked configuration reference must list the same properties");

		for (Map.Entry<String, ConfigurationTestSupport.PropertyRow> entry : documented.entrySet()) {
			String name = entry.getKey();
			ConfigurationTestSupport.PropertyRow row = entry.getValue();
			Map<String, Object> property = metadataByName.get(name);

			assertNonBlank(name, "type", property.get("type"));
			assertNonBlank(name, "description", property.get("description"));
			assertNonBlank(name, "sourceType", property.get("sourceType"));

			Class<?> sourceType = Class.forName((String) property.get("sourceType"));
			ConfigurationProperties annotation = sourceType.getAnnotation(ConfigurationProperties.class);
			assertNotNull(annotation, () -> "metadata source type must be @ConfigurationProperties: " + sourceType);
			assertTrue(name.startsWith(annotation.prefix() + "."),
					() -> name + " must start with prefix " + annotation.prefix());
			assertEquals(1, countMatchingPrefixes(annotation.prefix()),
					() -> "each feature must have one typed configuration class for prefix " + annotation.prefix());

			String documentedDefault = ConfigurationTestSupport.unquoteCode(row.defaultValue());
			if ("none".equals(documentedDefault)) {
				assertFalse(property.containsKey("defaultValue"),
						() -> name + " must not have an implicit default value");
			}
			else if (!documentedDefault.startsWith("empty list") && !row.type().startsWith("`List<")) {
				Object actualDefault = property.get("defaultValue");
				assertEquals(documentedDefault, String.valueOf(actualDefault), name + " default");
			}
		}
	}

	@Test
	@SuppressWarnings("unchecked")
	void generatedMetadataDeclaresEveryFeatureClassAndPrefix() throws Exception {
		Map<String, Object> metadata = JSON_PARSER.parseMap(readMetadataResource());
		List<Map<String, Object>> metadataGroups = (List<Map<String, Object>>) metadata.get("groups");
		assertNotNull(metadataGroups, "generated metadata must contain groups");

		Map<String, Map<String, Object>> groupsByName = new LinkedHashMap<>();
		for (Map<String, Object> group : metadataGroups) {
			groupsByName.put((String) group.get("name"), group);
		}
		assertEquals(ConfigurationTestSupport.ALL_PROPERTIES_CLASSES.size(), groupsByName.size());

		Set<String> expectedPrefixes = new LinkedHashSet<>();
		for (Class<?> propertiesClass : ConfigurationTestSupport.ALL_PROPERTIES_CLASSES) {
			ConfigurationProperties annotation = propertiesClass.getAnnotation(ConfigurationProperties.class);
			assertNotNull(annotation, propertiesClass.getName() + " must be annotated with @ConfigurationProperties");
			String prefix = annotation.prefix();
			assertTrue(expectedPrefixes.add(prefix), "duplicate @ConfigurationProperties prefix: " + prefix);
			assertTrue(groupsByName.containsKey(prefix), "metadata missing group for " + prefix);
			assertEquals(propertiesClass.getName(), groupsByName.get(prefix).get("type"));
			assertEquals(propertiesClass.getName(), groupsByName.get(prefix).get("sourceType"));
		}
		assertEquals(expectedPrefixes, groupsByName.keySet());
	}

	private static long countMatchingPrefixes(String prefix) {
		return ConfigurationTestSupport.ALL_PROPERTIES_CLASSES.stream()
			.filter(type -> prefix.equals(type.getAnnotation(ConfigurationProperties.class).prefix()))
			.count();
	}

	private static void assertNonBlank(String propertyName, String attribute, Object value) {
		assertNotNull(value, () -> propertyName + " metadata missing " + attribute);
		assertFalse(value.toString().isBlank(), () -> propertyName + " metadata has blank " + attribute);
	}

	private static String readMetadataResource() throws IOException {
		String resource = "META-INF/spring-configuration-metadata.json";
		try (InputStream stream = ConfigurationMetadataTest.class.getClassLoader().getResourceAsStream(resource)) {
			assertNotNull(stream, "generated " + resource + " must be on the test classpath");
			return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

}
