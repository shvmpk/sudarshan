package com.shvmpk.sudarshan.multitenancy.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * JPA entity persisting tenant metadata and lifecycle state in {@code sudarshan_tenants}.
 */
@Entity
@Table(name = "sudarshan_tenants")
public class TenantRecordEntity {

	@Id
	@Column(name = "tenant_id", nullable = false, length = 255)
	private String tenantId;

	@Column(name = "display_name", nullable = false, length = 255)
	private String displayName;

	@Column(name = "status", nullable = false, length = 32)
	private String status;

	@Column(name = "realm_name", length = 255)
	private String realmName;

	@Column(name = "client_id", length = 255)
	private String clientId;

	@Column(name = "idp_alias", length = 255)
	private String idpAlias;

	@Column(name = "isolation_mode", nullable = false, length = 32)
	private String isolationMode;

	@Column(name = "isolation_key", nullable = false, length = 255)
	private String isolationKey;

	@Column(name = "config_json", nullable = false, columnDefinition = "TEXT")
	private String configJson;

	@Column(name = "created_at", nullable = false)
	private Instant createdAt;

	@Column(name = "updated_at", nullable = false)
	private Instant updatedAt;

	protected TenantRecordEntity() {
	}

	public TenantRecordEntity(String tenantId, String displayName, String status, String realmName, String clientId,
			String idpAlias, String isolationMode, String isolationKey, String configJson, Instant createdAt,
			Instant updatedAt) {
		this.tenantId = Objects.requireNonNull(tenantId, "tenantId must not be null");
		this.displayName = Objects.requireNonNull(displayName, "displayName must not be null");
		this.status = Objects.requireNonNull(status, "status must not be null");
		this.realmName = realmName;
		this.clientId = clientId;
		this.idpAlias = idpAlias;
		this.isolationMode = Objects.requireNonNull(isolationMode, "isolationMode must not be null");
		this.isolationKey = Objects.requireNonNull(isolationKey, "isolationKey must not be null");
		this.configJson = Objects.requireNonNull(configJson, "configJson must not be null");
		this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
		this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

	public String getTenantId() {
		return this.tenantId;
	}

	public String getDisplayName() {
		return this.displayName;
	}

	public void setDisplayName(String displayName) {
		this.displayName = displayName;
	}

	public String getStatus() {
		return this.status;
	}

	public void setStatus(String status) {
		this.status = status;
	}

	public String getRealmName() {
		return this.realmName;
	}

	public void setRealmName(String realmName) {
		this.realmName = realmName;
	}

	public String getClientId() {
		return this.clientId;
	}

	public void setClientId(String clientId) {
		this.clientId = clientId;
	}

	public String getIdpAlias() {
		return this.idpAlias;
	}

	public void setIdpAlias(String idpAlias) {
		this.idpAlias = idpAlias;
	}

	public String getIsolationMode() {
		return this.isolationMode;
	}

	public String getIsolationKey() {
		return this.isolationKey;
	}

	public String getConfigJson() {
		return this.configJson;
	}

	public void setConfigJson(String configJson) {
		this.configJson = configJson;
	}

	public Instant getCreatedAt() {
		return this.createdAt;
	}

	public Instant getUpdatedAt() {
		return this.updatedAt;
	}

	public void setUpdatedAt(Instant updatedAt) {
		this.updatedAt = updatedAt;
	}

}
