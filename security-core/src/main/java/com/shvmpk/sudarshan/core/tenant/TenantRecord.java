package com.shvmpk.sudarshan.core.tenant;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable framework-owned metadata for a registered tenant.
 *
 * <p>
 * Stores tenant identity, lifecycle state, optional tenant-specific Keycloak
 * realm/client/IdP mapping, isolation mode and key, and non-sensitive configuration
 * metadata. Never stores passwords, secrets, or user records.
 * </p>
 */
public record TenantRecord(String tenantId, String displayName, TenantStatus status, Optional<String> realmName,
		Optional<String> clientId, Optional<String> idpAlias, TenantIsolationMode isolationMode, String isolationKey,
		Map<String, Object> config, Instant createdAt, Instant updatedAt) {

	public TenantRecord {
		tenantId = ImmutableData.requireText(tenantId, "tenantId", 255);
		displayName = ImmutableData.requireText(displayName, "displayName", 255);
		status = Objects.requireNonNull(status, "status must not be null");
		realmName = ImmutableData.requireOptionalText(Objects.requireNonNull(realmName, "realmName must not be null"),
				"realmName", 255);
		clientId = ImmutableData.requireOptionalText(Objects.requireNonNull(clientId, "clientId must not be null"),
				"clientId", 255);
		idpAlias = ImmutableData.requireOptionalText(Objects.requireNonNull(idpAlias, "idpAlias must not be null"),
				"idpAlias", 255);
		isolationMode = Objects.requireNonNull(isolationMode, "isolationMode must not be null");
		isolationKey = ImmutableData.requireText(isolationKey, "isolationKey", 255);
		config = ImmutableData.freezeStringMap(config, "config", 255);
		createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
		updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

	@Override
	public String toString() {
		return "TenantRecord[tenantId=" + tenantId + ", status=" + status + ", isolationMode=" + isolationMode
				+ ", realmConfigured=" + realmName.isPresent() + ", clientConfigured=" + clientId.isPresent()
				+ ", idpConfigured=" + idpAlias.isPresent() + ", configKeys=" + config.size() + "]";
	}

}
