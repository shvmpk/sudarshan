package com.shvmpk.sudarshan.abac.attribute;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies dynamic ABAC attribute registration, mapping, snapshot
 * immutability, value validation, and resolved-attribute behavior.
 */
class AbacAttributeRegistryTest {

	@Test
	void defaultRegistryPreRegistersGenericBuiltIns() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		AbacAttributeSnapshot snapshot = registry.snapshot();

		assertEquals(1, registry.revision());
		assertEquals(1, snapshot.revision());
		assertEquals(AbacBuiltInAttributes.definitions().size(), snapshot.definitions().size());
		for (AbacAttributeDefinition definition : AbacBuiltInAttributes.definitions()) {
			assertEquals(definition, snapshot.find(definition.name()).orElseThrow());
		}
		assertEquals(AbacAttributeCategory.DEPARTMENT,
				snapshot.find(AbacBuiltInAttributes.USER_DEPARTMENT).orElseThrow().category());
		assertEquals(AbacValueType.STRING_SET,
				snapshot.find(AbacBuiltInAttributes.USER_ROLES).orElseThrow().valueType());
		assertEquals(AbacValueType.INSTANT,
				snapshot.find(AbacBuiltInAttributes.TIME_NOW).orElseThrow().valueType());
		assertTrue(snapshot.find("unregistered").isEmpty());
		assertThrows(UnsupportedOperationException.class, () -> snapshot.definitions().clear());
	}

	@Test
	void dynamicRegistrationMappingRemovalAndReplacementPublishNewSnapshots() {
		DefaultAbacAttributeRegistry registry = new DefaultAbacAttributeRegistry();
		AbacAttributeSnapshot initial = registry.snapshot();

		AbacAttributeDefinition departmentCode = AbacAttributeDefinition.mapping("department.code",
				AbacAttributeCategory.DEPARTMENT, AbacValueType.STRING, "deptCode");
		registry.register(departmentCode);
		AbacAttributeSnapshot afterRegister = registry.snapshot();
		assertEquals(2, afterRegister.revision());
		assertEquals(departmentCode, afterRegister.find("department.code").orElseThrow());
		assertTrue(initial.find("department.code").isEmpty());
		assertEquals(1, initial.revision());

		registry.register(departmentCode);
		assertEquals(2, registry.revision());

		registry.map("department.code", AbacAttributeCategory.DEPARTMENT, AbacValueType.STRING, "costCenter");
		assertEquals(3, registry.revision());
		assertEquals("costCenter", registry.snapshot().find("department.code").orElseThrow().sourceKey());
		assertEquals("deptCode", afterRegister.find("department.code").orElseThrow().sourceKey());

		assertTrue(registry.remove("department.code"));
		assertEquals(4, registry.revision());
		assertTrue(registry.snapshot().find("department.code").isEmpty());
		assertFalse(registry.remove("department.code"));
		assertEquals(4, registry.revision());
	}

	@Test
	void factoriesAndReplaceDefinitionsMaintainImmutableSnapshots() {
		assertTrue(DefaultAbacAttributeRegistry.empty().snapshot().definitions().isEmpty());
		assertEquals(0, DefaultAbacAttributeRegistry.empty().revision());

		AbacAttributeDefinition first = AbacAttributeDefinition.of("risk.score",
				AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER);
		AbacAttributeDefinition replacement = AbacAttributeDefinition.mapping("risk.score",
				AbacAttributeCategory.CUSTOM, AbacValueType.NUMBER, "currentRisk");
		DefaultAbacAttributeRegistry registry = DefaultAbacAttributeRegistry
			.withDefinitions(List.of(first));
		assertEquals(1, registry.revision());
		assertEquals(Set.of("risk.score"), registry.snapshot().definitions().keySet());

		registry.replaceDefinitions(List.of(first, replacement));
		assertEquals(1, registry.snapshot().definitions().size());
		assertEquals(replacement, registry.snapshot().find("risk.score").orElseThrow());
		assertEquals(2, registry.revision());
		assertThrows(UnsupportedOperationException.class,
				() -> registry.snapshot().definitions().put("other", first));
	}

	@Test
	void rejectsMalformedDefinitionsSnapshotsAndResolvedAttributes() {
		assertThrows(NullPointerException.class, () -> new DefaultAbacAttributeRegistry().register(null));
		assertThrows(NullPointerException.class, () -> new DefaultAbacAttributeRegistry().remove(null));
		assertThrows(NullPointerException.class,
				() -> new DefaultAbacAttributeRegistry().replaceDefinitions(null));
		assertThrows(NullPointerException.class, () -> new DefaultAbacAttributeRegistry()
			.replaceDefinitions(java.util.Arrays.asList((AbacAttributeDefinition) null)));
		assertThrows(IllegalArgumentException.class,
				() -> AbacAttributeDefinition.of(" ", AbacAttributeCategory.USER, AbacValueType.STRING));
		assertThrows(IllegalArgumentException.class,
				() -> AbacAttributeDefinition.of("bad name", AbacAttributeCategory.USER, AbacValueType.STRING));
		assertThrows(IllegalArgumentException.class, () -> AbacAttributeDefinition
			.mapping("user.name", AbacAttributeCategory.USER, AbacValueType.STRING, " "));
		assertThrows(NullPointerException.class,
				() -> AbacAttributeDefinition.of("user.name", null, AbacValueType.STRING));
		assertThrows(NullPointerException.class,
				() -> AbacAttributeDefinition.of("user.name", AbacAttributeCategory.USER, null));
		assertThrows(NullPointerException.class, () -> AbacAttributeDefinition.of(null,
				AbacAttributeCategory.USER, AbacValueType.STRING));

		assertThrows(IllegalArgumentException.class, () -> AbacAttributeSnapshot.empty(-1));
		AbacAttributeDefinition definition = AbacAttributeDefinition.of("user.name",
				AbacAttributeCategory.USER, AbacValueType.STRING);
		assertThrows(IllegalArgumentException.class, () -> new AbacAttributeSnapshot(1,
				Map.of("different.name", definition)));
		assertThrows(NullPointerException.class, () -> new AbacAttributeSnapshot(1, null));

		AbacResolvedAttributes resolved = new AbacResolvedAttributes(Map.of("user.name", "alice"));
		assertEquals("alice", resolved.find("user.name").orElseThrow());
		assertTrue(resolved.contains("user.name"));
		assertFalse(resolved.contains("missing"));
		assertThrows(UnsupportedOperationException.class, () -> resolved.asMap().clear());
		Map<String, Object> nullValue = new LinkedHashMap<>();
		nullValue.put("user.name", null);
		assertThrows(NullPointerException.class, () -> new AbacResolvedAttributes(nullValue));
		assertThrows(NullPointerException.class, () -> new AbacResolvedAttributes(Map.of()).find(null));
		assertThrows(NullPointerException.class, () -> new AbacResolvedAttributes(Map.of()).contains(null));
	}

	@Test
	void valueTypesValidateAndNormalizeWithoutCoercion() {
		assertEquals("sales", AbacValueType.STRING.normalize("department", "sales"));
		assertThrows(IllegalArgumentException.class, () -> AbacValueType.STRING.normalize("department", 42));
		assertThrows(IllegalArgumentException.class, () -> AbacValueType.STRING.normalize("department", " "));

		assertEquals(7, AbacValueType.NUMBER.normalize("count", 7));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.NUMBER.normalize("count", Double.NaN));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.NUMBER.normalize("count", "7"));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.NUMBER.normalize("count", Float.POSITIVE_INFINITY));

		assertEquals(Boolean.TRUE, AbacValueType.BOOLEAN.normalize("owned", true));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.BOOLEAN.normalize("owned", "true"));

		Instant now = Instant.parse("2026-12-24T10:00:00Z");
		assertEquals(now, AbacValueType.INSTANT.normalize("time", now));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.INSTANT.normalize("time", "2026-12-24T10:00:00Z"));

		Object normalized = AbacValueType.STRING_SET.normalize("groups", List.of("FINANCE", "AUDIT"));
		assertEquals(Set.of("FINANCE", "AUDIT"), normalized);
		assertThrows(UnsupportedOperationException.class,
				() -> ((java.util.Set<?>) normalized).clear());
		List<Object> invalidSet = new ArrayList<>();
		invalidSet.add("FINANCE");
		invalidSet.add(7);
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.STRING_SET.normalize("groups", invalidSet));
		assertThrows(IllegalArgumentException.class,
				() -> AbacValueType.STRING_SET.normalize("groups", List.of(" ")));
		assertThrows(NullPointerException.class, () -> AbacValueType.STRING.normalize("department", null));
	}

}
