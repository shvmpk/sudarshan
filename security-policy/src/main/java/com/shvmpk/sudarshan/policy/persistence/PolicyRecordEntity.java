package com.shvmpk.sudarshan.policy.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * JPA entity tracking the head metadata and lock row of a stored policy.
 */
@Entity
@Table(name = "sudarshan_policies")
public class PolicyRecordEntity {

	@Id
	@Column(name = "policy_id", nullable = false, length = 255)
	private String policyId;

	@Column(name = "tenant_id", length = 255)
	private String tenantId;

	@Column(name = "application_id", length = 255)
	private String applicationId;

	@Column(name = "active_version")
	private Long activeVersion;

	@Column(name = "latest_version", nullable = false)
	private long latestVersion;

	@Column(name = "updated_at", nullable = false)
	private Instant updatedAt;

	protected PolicyRecordEntity() {
	}

	public PolicyRecordEntity(String policyId, String tenantId, String applicationId, Long activeVersion,
			long latestVersion, Instant updatedAt) {
		this.policyId = Objects.requireNonNull(policyId, "policyId must not be null");
		this.tenantId = tenantId;
		this.applicationId = applicationId;
		this.activeVersion = activeVersion;
		this.latestVersion = latestVersion;
		this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

	public String getPolicyId() {
		return this.policyId;
	}

	public String getTenantId() {
		return this.tenantId;
	}

	public String getApplicationId() {
		return this.applicationId;
	}

	public Long getActiveVersion() {
		return this.activeVersion;
	}

	public void setActiveVersion(Long activeVersion) {
		this.activeVersion = activeVersion;
	}

	public long getLatestVersion() {
		return this.latestVersion;
	}

	public void setLatestVersion(long latestVersion) {
		this.latestVersion = latestVersion;
	}

	public Instant getUpdatedAt() {
		return this.updatedAt;
	}

	public void setUpdatedAt(Instant updatedAt) {
		this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

}
