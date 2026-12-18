package com.shvmpk.sudarshan.core.audit;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable security audit event.
 *
 * <p>Producers must populate only safe identifiers and pre-redacted metadata.
 * Passwords, access or refresh tokens, client secrets, and unnecessary
 * personal data must never be placed in any field.</p>
 */
public final class AuditEvent {

	private final String eventId;
	private final Instant timestamp;
	private final Optional<String> actorId;
	private final Optional<String> target;
	private final Optional<String> tenantId;
	private final Optional<String> applicationId;
	private final AuditCategory category;
	private final String action;
	private final AuditOutcome outcome;
	private final Optional<String> sourceIp;
	private final Optional<CorrelationId> correlationId;
	private final Map<String, Object> metadata;

	private AuditEvent(Builder builder) {
		this.eventId = builder.eventId == null
				? UUID.randomUUID().toString()
				: ImmutableData.requireToken(builder.eventId, "eventId", 128);
		this.timestamp = builder.timestamp == null ? Instant.now() : builder.timestamp;
		this.actorId = ImmutableData.optionalText(builder.actorId, "actorId", 512);
		this.target = ImmutableData.optionalText(builder.target, "target", 1024);
		this.tenantId = ImmutableData.optionalText(builder.tenantId, "tenantId", 255);
		this.applicationId = ImmutableData.optionalText(builder.applicationId, "applicationId", 255);
		this.category = Objects.requireNonNull(builder.category, "category must not be null");
		this.action = ImmutableData.requireText(builder.action, "action", 256);
		this.outcome = Objects.requireNonNull(builder.outcome, "outcome must not be null");
		this.sourceIp = ImmutableData.optionalText(builder.sourceIp, "sourceIp", 64);
		this.correlationId = Optional.ofNullable(builder.correlationId);
		this.metadata = ImmutableData.freezeStringMap(builder.metadata, "metadata", 255);
	}

	public static Builder builder(AuditCategory category, String action, AuditOutcome outcome) {
		return new Builder(category, action, outcome);
	}

	public static AuditEvent of(AuditCategory category, String action, AuditOutcome outcome) {
		return builder(category, action, outcome).build();
	}

	public String eventId() {
		return eventId;
	}

	public Instant timestamp() {
		return timestamp;
	}

	public Optional<String> actorId() {
		return actorId;
	}

	public Optional<String> target() {
		return target;
	}

	public Optional<String> tenantId() {
		return tenantId;
	}

	public Optional<String> applicationId() {
		return applicationId;
	}

	public AuditCategory category() {
		return category;
	}

	public String action() {
		return action;
	}

	public AuditOutcome outcome() {
		return outcome;
	}

	public Optional<String> sourceIp() {
		return sourceIp;
	}

	public Optional<CorrelationId> correlationId() {
		return correlationId;
	}

	public Map<String, Object> metadata() {
		return metadata;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AuditEvent that)) {
			return false;
		}
		return eventId.equals(that.eventId)
				&& timestamp.equals(that.timestamp)
				&& actorId.equals(that.actorId)
				&& target.equals(that.target)
				&& tenantId.equals(that.tenantId)
				&& applicationId.equals(that.applicationId)
				&& category == that.category
				&& action.equals(that.action)
				&& outcome == that.outcome
				&& sourceIp.equals(that.sourceIp)
				&& correlationId.equals(that.correlationId)
				&& metadata.equals(that.metadata);
	}

	@Override
	public int hashCode() {
		return Objects.hash(eventId, timestamp, actorId, target, tenantId, applicationId, category, action, outcome,
				sourceIp, correlationId, metadata);
	}

	@Override
	public String toString() {
		return "AuditEvent[eventId=" + eventId
				+ ", timestamp=" + timestamp
				+ ", category=" + category
				+ ", action=" + action
				+ ", outcome=" + outcome
				+ ", actorPresent=" + actorId.isPresent()
				+ ", targetPresent=" + target.isPresent()
				+ ", tenantPresent=" + tenantId.isPresent()
				+ ", applicationPresent=" + applicationId.isPresent()
				+ ", sourceIpPresent=" + sourceIp.isPresent()
				+ ", correlationId=" + correlationId.map(CorrelationId::value).orElse("none")
				+ ", metadataKeys=" + metadata.size() + "]";
	}

	public static final class Builder {

		private final AuditCategory category;
		private final String action;
		private final AuditOutcome outcome;
		private String eventId;
		private Instant timestamp;
		private String actorId;
		private String target;
		private String tenantId;
		private String applicationId;
		private String sourceIp;
		private CorrelationId correlationId;
		private final Map<String, Object> metadata = new LinkedHashMap<>();

		private Builder(AuditCategory category, String action, AuditOutcome outcome) {
			this.category = category;
			this.action = action;
			this.outcome = outcome;
		}

		public Builder eventId(String eventId) {
			this.eventId = eventId;
			return this;
		}

		public Builder timestamp(Instant timestamp) {
			this.timestamp = Objects.requireNonNull(timestamp, "timestamp must not be null");
			return this;
		}

		public Builder actorId(String actorId) {
			this.actorId = actorId;
			return this;
		}

		public Builder target(String target) {
			this.target = target;
			return this;
		}

		public Builder tenantId(String tenantId) {
			this.tenantId = tenantId;
			return this;
		}

		public Builder applicationId(String applicationId) {
			this.applicationId = applicationId;
			return this;
		}

		public Builder sourceIp(String sourceIp) {
			this.sourceIp = sourceIp;
			return this;
		}

		public Builder correlationId(CorrelationId correlationId) {
			this.correlationId = Objects.requireNonNull(correlationId, "correlationId must not be null");
			return this;
		}

		public Builder metadata(Map<String, ?> metadata) {
			Objects.requireNonNull(metadata, "metadata must not be null");
			this.metadata.clear();
			this.metadata.putAll(metadata);
			return this;
		}

		public Builder metadata(String key, Object value) {
			this.metadata.put(Objects.requireNonNull(key, "metadata key must not be null"),
					Objects.requireNonNull(value, "metadata value must not be null"));
			return this;
		}

		public AuditEvent build() {
			return new AuditEvent(this);
		}
	}
}
