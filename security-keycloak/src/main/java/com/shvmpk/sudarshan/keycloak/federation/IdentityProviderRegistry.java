package com.shvmpk.sudarshan.keycloak.federation;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

/**
 * Thread-safe, tenant-aware registry of Keycloak-brokered identity providers.
 */
public final class IdentityProviderRegistry {

	private final Map<String, IdentityProviderConfig> providers = new ConcurrentHashMap<>();

	public void register(IdentityProviderConfig config) {
		Objects.requireNonNull(config, "config must not be null");
		this.providers.put(config.alias(), config);
	}

	public boolean remove(String alias) {
		return this.providers.remove(alias) != null;
	}

	public Optional<IdentityProviderConfig> find(String alias, Optional<String> tenantId) {
		IdentityProviderConfig config = this.providers.get(alias);
		if (config == null || !config.enabled()) {
			return Optional.empty();
		}
		if (config.tenantId().isPresent() && !config.tenantId().equals(tenantId)) {
			return Optional.empty();
		}
		return Optional.of(config);
	}

	public IdentityProviderConfig requireForTenant(String alias, Optional<String> tenantId) {
		return find(alias, tenantId).orElseThrow(() -> new SudarshanException(SecurityErrorCode.FORBIDDEN));
	}

	/**
	 * Discovers enabled identity providers available to a tenant (global plus
	 * tenant-specific).
	 */
	public List<IdentityProviderConfig> discoverForTenant(Optional<String> tenantId) {
		return this.providers.values()
			.stream()
			.filter(IdentityProviderConfig::enabled)
			.filter(cfg -> cfg.tenantId().isEmpty() || cfg.tenantId().equals(tenantId))
			.sorted(Comparator.comparing(IdentityProviderConfig::alias))
			.toList();
	}

	/**
	 * Validates and maps external federated identity claims according to the registered
	 * provider's allowlisted {@code claimMappings}.
	 */
	public Map<String, Object> validateAndMapClaims(String alias, Optional<String> tenantId,
			Optional<String> tokenIssuer, Map<String, Object> externalClaims) {
		IdentityProviderConfig config = requireForTenant(alias, tenantId);
		if (config.expectedIssuer().isPresent()) {
			if (tokenIssuer.isEmpty() || !config.expectedIssuer().get().equals(tokenIssuer.get())) {
				throw new SudarshanException(SecurityErrorCode.INVALID_TOKEN);
			}
		}
		java.util.LinkedHashMap<String, Object> mapped = new java.util.LinkedHashMap<>();
		for (Map.Entry<String, String> mapping : config.claimMappings().entrySet()) {
			Object value = externalClaims.get(mapping.getKey());
			if (value != null) {
				mapped.put(mapping.getValue(), value);
			}
		}
		return java.util.Collections.unmodifiableMap(mapped);
	}

}
