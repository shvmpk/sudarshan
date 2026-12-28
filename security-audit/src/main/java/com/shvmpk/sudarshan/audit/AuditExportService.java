package com.shvmpk.sudarshan.audit;

import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.context.CorrelationId;

/**
 * Exports audit events in redacted JSON Lines or CSV format.
 *
 * <p>
 * Neutralizes CSV formula injection prefixes ({@code =}, {@code +}, {@code -}, {@code @},
 * tab, CR) so exported files open safely in spreadsheet software.
 * </p>
 */
public final class AuditExportService {

	private final AuditStore store;

	private final StructuredAuditLogger formatter;

	public AuditExportService(AuditStore store) {
		this.store = Objects.requireNonNull(store, "store must not be null");
		this.formatter = new StructuredAuditLogger();
	}

	public String exportJsonLines(AuditStore.AuditQuery query) {
		List<AuditEvent> events = this.store.query(query);
		StringBuilder out = new StringBuilder();
		for (AuditEvent event : events) {
			out.append(this.formatter.toJson(event)).append('\n');
		}
		return out.toString();
	}

	public String exportCsv(AuditStore.AuditQuery query) {
		List<AuditEvent> events = this.store.query(query);
		StringBuilder out = new StringBuilder(
				"eventId,timestamp,category,action,outcome,actorId,target,tenantId,applicationId,sourceIp,correlationId\n");
		for (AuditEvent event : events) {
			out.append(csv(event.eventId()))
				.append(',')
				.append(csv(event.timestamp().toString()))
				.append(',')
				.append(csv(event.category().name()))
				.append(',')
				.append(csv(AuditRedactor.scrubText(event.action())))
				.append(',')
				.append(csv(event.outcome().name()))
				.append(',')
				.append(csv(event.actorId().map(AuditRedactor::scrubText).orElse("")))
				.append(',')
				.append(csv(event.target().map(AuditRedactor::scrubText).orElse("")))
				.append(',')
				.append(csv(event.tenantId().orElse("")))
				.append(',')
				.append(csv(event.applicationId().orElse("")))
				.append(',')
				.append(csv(event.sourceIp().orElse("")))
				.append(',')
				.append(csv(event.correlationId().map(CorrelationId::value).orElse("")))
				.append('\n');
		}
		return out.toString();
	}

	private static String csv(String raw) {
		if (raw == null) {
			return "\"\"";
		}
		String safe = raw;
		if (!safe.isEmpty()) {
			char first = safe.charAt(0);
			if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
				safe = "'" + safe;
			}
		}
		return "\"" + safe.replace("\"", "\"\"") + "\"";
	}

}
