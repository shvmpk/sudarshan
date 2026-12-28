package com.shvmpk.sudarshan.core.audit;

import java.util.Objects;

/**
 * Producer-facing contract for publishing immutable security audit events.
 *
 * <p>
 * Security-critical producers call this publisher instead of writing directly to a sink.
 * Implementations deliver the event to the configured audit pipeline and must never
 * silently discard it: delivery failures propagate as runtime exceptions so the caller
 * can apply its fail-closed policy. Events must contain only safe identifiers and
 * pre-redacted metadata; passwords, tokens, client secrets, and unnecessary personal data
 * must never be included.
 * </p>
 */
@FunctionalInterface
public interface AuditPublisher {

	/**
	 * Publishes an immutable audit event.
	 * @param event audit event to publish
	 */
	void publish(AuditEvent event);

	/**
	 * Publishes an immutable audit event after validating it is present.
	 * @param event audit event to publish
	 */
	default void publishRequired(AuditEvent event) {
		publish(Objects.requireNonNull(event, "event must not be null"));
	}

}
