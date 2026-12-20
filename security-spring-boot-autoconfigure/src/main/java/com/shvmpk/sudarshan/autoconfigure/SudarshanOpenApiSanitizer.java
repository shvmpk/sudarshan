package com.shvmpk.sudarshan.autoconfigure;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Paths;
import io.swagger.v3.oas.models.media.Schema;
import org.springdoc.core.customizers.OpenApiCustomizer;

/**
 * SpringDoc {@link OpenApiCustomizer} that removes internal paths, internal
 * schemas, and sensitive credential/token schema properties.
 *
 * <p>Kept in its own top-level class so Swagger/SpringDoc types are never
 * referenced during auto-configuration introspection when SpringDoc is absent.</p>
 */
final class SudarshanOpenApiSanitizer implements OpenApiCustomizer {

	private static final Set<String> SENSITIVE_PROPERTY_NAMES = Set.of(
			"password",
			"clientsecret",
			"secret",
			"accesstoken",
			"refreshtoken",
			"idtoken",
			"token",
			"credential",
			"credentials",
			"privatekey",
			"apikey");

	@Override
	@SuppressWarnings("rawtypes")
	public void customise(OpenAPI openApi) {
		if (openApi == null) {
			return;
		}
		Paths paths = openApi.getPaths();
		if (paths != null) {
			List<String> internalPaths = new ArrayList<>();
			for (String path : paths.keySet()) {
				if (isInternalPath(path)) {
					internalPaths.add(path);
				}
			}
			internalPaths.forEach(paths::remove);
		}
		Components components = openApi.getComponents();
		if (components == null || components.getSchemas() == null) {
			return;
		}
		Map<String, Schema> schemas = components.getSchemas();
		List<String> internalSchemas = new ArrayList<>();
		for (Map.Entry<String, Schema> entry : schemas.entrySet()) {
			String schemaName = entry.getKey();
			if (isInternalSchema(schemaName)) {
				internalSchemas.add(schemaName);
				continue;
			}
			stripSensitiveProperties(entry.getValue());
		}
		internalSchemas.forEach(schemas::remove);
	}

	private static boolean isInternalPath(String path) {
		return path != null && (path.equals("/error")
				|| path.equals("/internal")
				|| path.startsWith("/internal/")
				|| path.equals("/actuator")
				|| path.startsWith("/actuator/"));
	}

	private static boolean isInternalSchema(String schemaName) {
		if (schemaName == null) {
			return false;
		}
		String lower = schemaName.toLowerCase(Locale.ROOT);
		return lower.startsWith("internal") || lower.endsWith("secret");
	}

	@SuppressWarnings({ "rawtypes", "unchecked" })
	private static void stripSensitiveProperties(Schema schema) {
		if (schema == null || schema.getProperties() == null) {
			return;
		}
		Map<String, Schema> properties = schema.getProperties();
		List<String> toRemove = new ArrayList<>();
		for (String propertyName : properties.keySet()) {
			if (isSensitivePropertyName(propertyName)) {
				toRemove.add(propertyName);
			}
		}
		toRemove.forEach(properties::remove);
		if (schema.getRequired() != null) {
			List<String> required = new ArrayList<>(schema.getRequired());
			required.removeAll(toRemove);
			schema.setRequired(required);
		}
	}

	private static boolean isSensitivePropertyName(String name) {
		if (name == null) {
			return false;
		}
		String normalized = name.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
		return SENSITIVE_PROPERTY_NAMES.contains(normalized);
	}

}
