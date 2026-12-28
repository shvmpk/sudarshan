package com.shvmpk.sudarshan.autoconfigure.preset;

import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties.Preset;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

/**
 * Approved preset feature-flag matrix.
 *
 * <p>
 * Presets supply only feature-flag defaults. Non-flag settings (Keycloak URLs and realm,
 * tenant settings, policy storage, datasource, admin credentials, OPA URL, and Redis URL)
 * are never defaulted here.
 * </p>
 */
public final class PresetFeatureDefaults {

	/** Property that selects the active preset. */
	public static final String PRESET_PROPERTY = "enterprise.security.preset";

	/** Preset used when {@link #PRESET_PROPERTY} is absent. */
	public static final String DEFAULT_PRESET = "basic";

	private static final Map<Preset, Map<String, Object>> DEFAULTS = createDefaults();

	private PresetFeatureDefaults() {
	}

	/**
	 * Resolves a configured preset value. Absent values select {@code basic}; values are
	 * trimmed and matched case-insensitively.
	 * @param value configured preset value, or {@code null} when absent
	 * @return resolved preset
	 * @throws SudarshanConfigurationException when the value is blank or not a supported
	 * preset
	 */
	public static Preset resolvePreset(String value) {
		if (value == null) {
			return Preset.BASIC;
		}
		String normalized = value.trim();
		if (normalized.isEmpty()) {
			throw new SudarshanConfigurationException(ValidationMessages.INVALID_PRESET_VALUE);
		}
		try {
			return Preset.valueOf(normalized.toUpperCase(Locale.ROOT));
		}
		catch (IllegalArgumentException ex) {
			throw new SudarshanConfigurationException(ValidationMessages.INVALID_PRESET_VALUE);
		}
	}

	/**
	 * Returns the immutable feature-flag defaults for a preset.
	 * @param preset resolved preset
	 * @return property name to flag value mapping
	 */
	public static Map<String, Object> defaultsFor(Preset preset) {
		return DEFAULTS.get(preset);
	}

	private static Map<Preset, Map<String, Object>> createDefaults() {
		Map<Preset, Map<String, Object>> defaults = new EnumMap<>(Preset.class);
		defaults.put(Preset.BASIC, flags(false, false, false, false, false, false, false, false, false, false, false,
				false, false, false, false));
		defaults.put(Preset.ADVANCED, flags(true, false, true, true, true, true, true, false, false, false, false,
				false, false, false, false));
		defaults.put(Preset.ENTERPRISE,
				flags(true, true, true, true, true, true, true, true, true, true, true, true, true, true, true));
		return Collections.unmodifiableMap(defaults);
	}

	private static Map<String, Object> flags(boolean authorizationEnabled, boolean abacEnabled,
			boolean identityManagementEnabled, boolean auditEnabled, boolean auditPersistent, boolean auditAsync,
			boolean metricsEnabled, boolean tracingEnabled, boolean mfaEnabled, boolean ssoEnabled,
			boolean federationEnabled, boolean policyEnabled, boolean multitenancyEnabled, boolean opaEnabled,
			boolean redisEnabled) {
		Map<String, Object> flags = new LinkedHashMap<>();
		flags.put("enterprise.security.enabled", true);
		flags.put("enterprise.security.provider.type", "keycloak");
		flags.put("enterprise.security.authentication.oauth2.enabled", true);
		flags.put("enterprise.security.authentication.oidc.enabled", true);
		flags.put("enterprise.security.authentication.sso.enabled", ssoEnabled);
		flags.put("enterprise.security.authentication.federation.enabled", federationEnabled);
		flags.put("enterprise.security.jwt.validate-issuer", true);
		flags.put("enterprise.security.jwt.validate-audience", true);
		flags.put("enterprise.security.cors.enabled", true);
		flags.put("enterprise.security.authorization.enabled", authorizationEnabled);
		flags.put("enterprise.security.authorization.rbac.enabled", authorizationEnabled);
		flags.put("enterprise.security.authorization.groups.enabled", authorizationEnabled);
		flags.put("enterprise.security.authorization.permissions.enabled", authorizationEnabled);
		flags.put("enterprise.security.authorization.annotations.enabled", authorizationEnabled);
		flags.put("enterprise.security.authorization.abac.enabled", abacEnabled);
		flags.put("enterprise.security.identity-management.enabled", identityManagementEnabled);
		flags.put("enterprise.security.audit.enabled", auditEnabled);
		flags.put("enterprise.security.audit.persistent", auditPersistent);
		flags.put("enterprise.security.audit.async", auditAsync);
		flags.put("enterprise.security.observability.metrics.enabled", metricsEnabled);
		flags.put("enterprise.security.observability.tracing.enabled", tracingEnabled);
		flags.put("enterprise.security.mfa.enabled", mfaEnabled);
		flags.put("enterprise.security.policy.enabled", policyEnabled);
		flags.put("enterprise.security.multitenancy.enabled", multitenancyEnabled);
		flags.put("enterprise.security.integrations.opa.enabled", opaEnabled);
		flags.put("enterprise.security.integrations.redis.enabled", redisEnabled);
		return Collections.unmodifiableMap(flags);
	}

}
