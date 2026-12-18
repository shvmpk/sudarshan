package com.shvmpk.sudarshan.core.context;

import java.util.UUID;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Safe, non-empty correlation identifier used to connect logs, audit events,
 * and error responses for a single request or operation.
 *
 * @param value correlation identifier value
 */
public record CorrelationId(String value) {

	/** Stable structured-logging field name for the active correlation ID. */
	public static final String MDC_KEY = "correlationId";

	public CorrelationId {
		value = ImmutableData.requireToken(value, "correlationId", 128);
	}

	/**
	 * Generates a new random correlation identifier.
	 *
	 * @return a new correlation identifier
	 */
	public static CorrelationId generate() {
		return new CorrelationId(UUID.randomUUID().toString());
	}

	@Override
	public String toString() {
		return value;
	}
}
