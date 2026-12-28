package com.shvmpk.sudarshan.core.audit;

/**
 * Extension point for audit event delivery or persistence.
 *
 * <p>
 * Implementations must never silently discard an event. Delivery failures must be
 * reported by throwing a runtime exception so the audit pipeline can retry, emit a
 * redacted fallback log, increment failure metrics, and apply the configured fail-closed
 * policy for security-critical administrative writes.
 * </p>
 */
@FunctionalInterface
public interface AuditSink {

	/**
	 * Delivers an immutable audit event to this sink.
	 * @param event immutable audit event
	 */
	void write(AuditEvent event);

}
