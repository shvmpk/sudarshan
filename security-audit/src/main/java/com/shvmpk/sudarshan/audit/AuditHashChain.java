package com.shvmpk.sudarshan.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Deterministic SHA-256 hash-chain utility for tamper-evident append-only audit logs.
 */
public final class AuditHashChain {

	public static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

	private AuditHashChain() {
	}

	public static String computeHash(long sequence, String eventId, Instant occurredAt, String actorId, String target,
			String tenantId, String applicationId, String category, String action, String outcome, String sourceIp,
			String correlationId, String metadataJson, String previousHash) {
		Objects.requireNonNull(eventId, "eventId must not be null");
		Objects.requireNonNull(occurredAt, "occurredAt must not be null");
		Objects.requireNonNull(category, "category must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(outcome, "outcome must not be null");
		Objects.requireNonNull(metadataJson, "metadataJson must not be null");
		Objects.requireNonNull(previousHash, "previousHash must not be null");
		String canonical = sequence + "\u001f" + eventId + "\u001f" + occurredAt + "\u001f" + safe(actorId) + "\u001f"
				+ safe(target) + "\u001f" + safe(tenantId) + "\u001f" + safe(applicationId) + "\u001f" + category
				+ "\u001f" + action + "\u001f" + outcome + "\u001f" + safe(sourceIp) + "\u001f" + safe(correlationId)
				+ "\u001f" + metadataJson + "\u001f" + previousHash;
		return sha256Hex(canonical);
	}

	private static String safe(String value) {
		return (value == null) ? "" : value;
	}

	private static String sha256Hex(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException("SHA-256 unavailable", impossible);
		}
	}

}
