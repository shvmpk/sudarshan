package com.shvmpk.sudarshan.audit.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * Immutable append-only JPA entity representing a hash-chained security audit event row
 * in {@code sudarshan_audit_events}.
 */
@Entity
@Table(name = "sudarshan_audit_events")
public class AuditEventEntity {

	@Id
	@Column(name = "event_id", nullable = false, length = 128)
	private String eventId;

	@Column(name = "chain_sequence", nullable = false, unique = true)
	private long chainSequence;

	@Column(name = "occurred_at", nullable = false)
	private Instant occurredAt;

	@Column(name = "actor_id", length = 512)
	private String actorId;

	@Column(name = "target", length = 1024)
	private String target;

	@Column(name = "tenant_id", length = 255)
	private String tenantId;

	@Column(name = "application_id", length = 255)
	private String applicationId;

	@Column(name = "category", nullable = false, length = 64)
	private String category;

	@Column(name = "action", nullable = false, length = 256)
	private String action;

	@Column(name = "outcome", nullable = false, length = 32)
	private String outcome;

	@Column(name = "source_ip", length = 64)
	private String sourceIp;

	@Column(name = "correlation_id", length = 128)
	private String correlationId;

	@Column(name = "metadata_json", nullable = false, columnDefinition = "TEXT")
	private String metadataJson;

	@Column(name = "previous_hash", nullable = false, length = 64)
	private String previousHash;

	@Column(name = "record_hash", nullable = false, length = 64)
	private String recordHash;

	protected AuditEventEntity() {
	}

	public AuditEventEntity(String eventId, long chainSequence, Instant occurredAt, String actorId, String target,
			String tenantId, String applicationId, String category, String action, String outcome, String sourceIp,
			String correlationId, String metadataJson, String previousHash, String recordHash) {
		this.eventId = Objects.requireNonNull(eventId, "eventId must not be null");
		this.chainSequence = chainSequence;
		this.occurredAt = Objects.requireNonNull(occurredAt, "occurredAt must not be null");
		this.actorId = actorId;
		this.target = target;
		this.tenantId = tenantId;
		this.applicationId = applicationId;
		this.category = Objects.requireNonNull(category, "category must not be null");
		this.action = Objects.requireNonNull(action, "action must not be null");
		this.outcome = Objects.requireNonNull(outcome, "outcome must not be null");
		this.sourceIp = sourceIp;
		this.correlationId = correlationId;
		this.metadataJson = Objects.requireNonNull(metadataJson, "metadataJson must not be null");
		this.previousHash = Objects.requireNonNull(previousHash, "previousHash must not be null");
		this.recordHash = Objects.requireNonNull(recordHash, "recordHash must not be null");
	}

	public String getEventId() {
		return this.eventId;
	}

	public long getChainSequence() {
		return this.chainSequence;
	}

	public Instant getOccurredAt() {
		return this.occurredAt;
	}

	public String getActorId() {
		return this.actorId;
	}

	public String getTarget() {
		return this.target;
	}

	public String getTenantId() {
		return this.tenantId;
	}

	public String getApplicationId() {
		return this.applicationId;
	}

	public String getCategory() {
		return this.category;
	}

	public String getAction() {
		return this.action;
	}

	public String getOutcome() {
		return this.outcome;
	}

	public String getSourceIp() {
		return this.sourceIp;
	}

	public String getCorrelationId() {
		return this.correlationId;
	}

	public String getMetadataJson() {
		return this.metadataJson;
	}

	public String getPreviousHash() {
		return this.previousHash;
	}

	public String getRecordHash() {
		return this.recordHash;
	}

}
