package com.shvmpk.sudarshan.autoconfigure.startup;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Safe description of the effective feature states.
 *
 * <p>
 * Only feature names, boolean states, the preset name, and the provider type are
 * represented. Service URLs, credentials, client secrets, tenant identifiers, origins,
 * and other configured values are never included.
 * </p>
 */
public final class EffectiveFeatureMap {

	private EffectiveFeatureMap() {
	}

	/**
	 * Returns the effective feature states in a stable order.
	 * @param configuration bound configuration
	 * @return ordered feature-name to enabled-state map
	 */
	public static Map<String, Boolean> of(BoundSudarshanConfiguration configuration) {
		Map<String, Boolean> features = new LinkedHashMap<>();
		features.put("framework", configuration.root().isEnabled());
		features.put("oauth2", configuration.oauth2().isEnabled());
		features.put("oidc", configuration.oidc().isEnabled());
		features.put("sso", configuration.sso().isEnabled());
		features.put("federation", configuration.federation().isEnabled());
		features.put("jwt-issuer-validation", configuration.jwt().isValidateIssuer());
		features.put("jwt-audience-validation", configuration.jwt().isValidateAudience());
		features.put("cors", configuration.cors().isEnabled());
		features.put("openapi", configuration.openApi().isEnabled());
		features.put("authorization", configuration.authorization().isEnabled());
		features.put("rbac", configuration.rbac().isEnabled());
		features.put("groups", configuration.groups().isEnabled());
		features.put("permissions", configuration.permissions().isEnabled());
		features.put("annotations", configuration.annotations().isEnabled());
		features.put("abac", configuration.abac().isEnabled());
		features.put("identity-management", configuration.identityManagement().isEnabled());
		features.put("audit", configuration.audit().isEnabled());
		features.put("audit-persistent", configuration.audit().isPersistent());
		features.put("audit-async", configuration.audit().isAsync());
		features.put("metrics", configuration.metrics().isEnabled());
		features.put("tracing", configuration.tracing().isEnabled());
		features.put("mfa", configuration.mfa().isEnabled());
		features.put("policy", configuration.policy().isEnabled());
		features.put("multitenancy", configuration.multitenancy().isEnabled());
		features.put("isolation-enforcement", configuration.multitenancy().isEnforceIsolation());
		features.put("opa-integration", configuration.opa().isEnabled());
		features.put("redis-integration", configuration.redis().isEnabled());
		return Collections.unmodifiableMap(features);
	}

	/**
	 * Renders a safe single-line startup summary.
	 * @param configuration bound configuration
	 * @return sanitized summary containing only preset, provider, and feature states
	 */
	public static String describe(BoundSudarshanConfiguration configuration) {
		String flags = of(configuration).entrySet()
			.stream()
			.map(entry -> entry.getKey() + "=" + entry.getValue())
			.collect(Collectors.joining(", "));
		return "preset=" + configuration.root().getPreset() + ", provider=" + configuration.provider().getType() + ", "
				+ flags;
	}

}
