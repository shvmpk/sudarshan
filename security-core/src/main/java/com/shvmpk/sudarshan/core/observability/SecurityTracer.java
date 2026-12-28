package com.shvmpk.sudarshan.core.observability;

import java.util.Map;
import java.util.function.Supplier;

/**
 * Vendor-neutral security tracing hook.
 *
 * <p>
 * Implementations must reject or strip sensitive tags (tokens, secrets, passwords, PII)
 * before exporting spans.
 * </p>
 */
public interface SecurityTracer {

	/**
	 * Executes an operation inside a named span with safe, low-cardinality tags.
	 * @param spanName span name
	 * @param tags safe string tags
	 * @param operation traced work
	 * @param <T> result type
	 * @return operation result
	 */
	<T> T trace(String spanName, Map<String, String> tags, Supplier<T> operation);

	/**
	 * Wraps a runnable so the active trace context propagates to async executors.
	 * @param task task to wrap
	 * @return context-propagating runnable
	 */
	default Runnable wrap(Runnable task) {
		return task;
	}

	/**
	 * Shared no-op tracer when tracing is disabled.
	 */
	SecurityTracer NOOP = new SecurityTracer() {
		@Override
		public <T> T trace(String spanName, Map<String, String> tags, Supplier<T> operation) {
			return operation.get();
		}
	};

}
