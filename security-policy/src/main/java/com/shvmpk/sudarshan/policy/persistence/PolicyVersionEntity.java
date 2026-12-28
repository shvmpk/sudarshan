package com.shvmpk.sudarshan.policy.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * JPA entity representing an immutable stored version of a policy definition. Only the
 * activation flag toggles atomically during activation or rollback.
 */
@Entity
@Table(name = "sudarshan_policy_versions")
public class PolicyVersionEntity {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	@Column(name = "id", nullable = false)
	private Long id;

	@Column(name = "policy_id", nullable = false, length = 255)
	private String policyId;

	@Column(name = "version", nullable = false)
	private long version;

	@Column(name = "name", nullable = false, length = 255)
	private String name;

	@Column(name = "tenant_id", length = 255)
	private String tenantId;

	@Column(name = "application_id", length = 255)
	private String applicationId;

	@Column(name = "priority", nullable = false)
	private int priority;

	@Column(name = "effect", nullable = false, length = 16)
	private String effect;

	@Column(name = "specification_json", nullable = false, columnDefinition = "TEXT")
	private String specificationJson;

	@Column(name = "active", nullable = false)
	private boolean active;

	@Column(name = "created_at", nullable = false)
	private Instant createdAt;

	protected PolicyVersionEntity() {
	}

	public PolicyVersionEntity(String policyId, long version, String name, String tenantId, String applicationId,
			int priority, String effect, String specificationJson, boolean active, Instant createdAt) {
		this.policyId = Objects.requireNonNull(policyId, "policyId must not be null");
		this.version = version;
		this.name = Objects.requireNonNull(name, "name must not be null");
		this.tenantId = tenantId;
		this.applicationId = applicationId;
		this.priority = priority;
		this.effect = Objects.requireNonNull(effect, "effect must not be null");
		this.specificationJson = Objects.requireNonNull(specificationJson, "specificationJson must not be null");
		this.active = active;
		this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
	}

	public Long getId() {
		return this.id;
	}

	public String getPolicyId() {
		return this.policyId;
	}

	public long getVersion() {
		return this.version;
	}

	public String getName() {
		return this.name;
	}

	public String getTenantId() {
		return this.tenantId;
	}

	public String getApplicationId() {
		return this.applicationId;
	}

	public int getPriority() {
		return this.priority;
	}

	public String getEffect() {
		return this.effect;
	}

	public String getSpecificationJson() {
		return this.specificationJson;
	}

	public boolean isActive() {
		return this.active;
	}

	public void setActive(boolean active) {
		this.active = active;
	}

	public Instant getCreatedAt() {
		return this.createdAt;
	}

}
