package com.shvmpk.sudarshan.audit;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.context.CorrelationId;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.json.JsonMapper;

/**
 * Structured JSON {@link AuditSink} emitting fully redacted security events to SLF4J
 * under the dedicated {@code sudarshan.audit} logger.
 */
public final class StructuredAuditLogger implements AuditSink {

	private static final Logger AUDIT_LOG = LoggerFactory.getLogger("sudarshan.audit");

	private final AuditRedactor redactor;

	private final JsonMapper jsonMapper;

	public StructuredAuditLogger() {
		this(new AuditRedactor());
	}

	public StructuredAuditLogger(AuditRedactor redactor) {
		this.redactor = Objects.requireNonNull(redactor, "redactor must not be null");
		this.jsonMapper = JsonMapper.builder().build();
	}

	@Override
	public void write(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(event);
		AUDIT_LOG.info("{}", toJson(safe));
	}

	/**
	 * Formats an audit event as a compact single-line JSON document using the canonical
	 * schema.
	 */
	public String toJson(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(event);
		Map<String, Object> doc = new LinkedHashMap<>();
		doc.put("eventId", safe.eventId());
		doc.put("timestamp", safe.timestamp().toString());
		doc.put("category", safe.category().name());
		doc.put("action", safe.action());
		doc.put("outcome", safe.outcome().name());
		safe.actorId().ifPresent(v -> doc.put("actorId", v));
		safe.target().ifPresent(v -> doc.put("target", v));
		safe.tenantId().ifPresent(v -> doc.put("tenantId", v));
		safe.applicationId().ifPresent(v -> doc.put("applicationId", v));
		safe.sourceIp().ifPresent(v -> doc.put("sourceIp", v));
		safe.correlationId().map(CorrelationId::value).ifPresent(v -> doc.put("correlationId", v));
		if (!safe.metadata().isEmpty()) {
			doc.put("metadata", safe.metadata());
		}
		return this.jsonMapper.writeValueAsString(doc);
	}

}
