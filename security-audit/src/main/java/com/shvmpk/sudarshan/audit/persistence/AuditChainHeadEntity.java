package com.shvmpk.sudarshan.audit.persistence;

import java.time.Instant;
import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * JPA lock row maintaining the monotonic sequence and tail SHA-256 hash of the
 * append-only audit chain.
 */
@Entity
@Table(name = "sudarshan_audit_chain_head")
public class AuditChainHeadEntity {

	public static final String DEFAULT_CHAIN_ID = "default";

	@Id
	@Column(name = "chain_id", nullable = false, length = 64)
	private String chainId;

	@Column(name = "last_sequence", nullable = false)
	private long lastSequence;

	@Column(name = "last_hash", nullable = false, length = 64)
	private String lastHash;

	@Column(name = "updated_at", nullable = false)
	private Instant updatedAt;

	protected AuditChainHeadEntity() {
	}

	public AuditChainHeadEntity(String chainId, long lastSequence, String lastHash, Instant updatedAt) {
		this.chainId = Objects.requireNonNull(chainId, "chainId must not be null");
		this.lastSequence = lastSequence;
		this.lastHash = Objects.requireNonNull(lastHash, "lastHash must not be null");
		this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

	public String getChainId() {
		return this.chainId;
	}

	public long getLastSequence() {
		return this.lastSequence;
	}

	public void setLastSequence(long lastSequence) {
		this.lastSequence = lastSequence;
	}

	public String getLastHash() {
		return this.lastHash;
	}

	public void setLastHash(String lastHash) {
		this.lastHash = Objects.requireNonNull(lastHash, "lastHash must not be null");
	}

	public Instant getUpdatedAt() {
		return this.updatedAt;
	}

	public void setUpdatedAt(Instant updatedAt) {
		this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt must not be null");
	}

}
