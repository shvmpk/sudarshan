package com.shvmpk.sudarshan.audit;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reliable {@link AuditPublisher} supporting synchronous or bounded asynchronous delivery
 * with retries, backpressure, redacted fallback logging, failure metrics, and clean
 * shutdown drain.
 *
 * <p>
 * Implements approved decision AD-13:
 * </p>
 * <ul>
 * <li>{@link #publishRequired(AuditEvent)} (security-critical administrative writes)
 * delivers synchronously with retries and throws {@link SecurityErrorCode#AUDIT_FAILURE}
 * when any sink fails so the mutation fails closed.</li>
 * <li>{@link #publish(AuditEvent)} (runtime auth/authz traffic) uses the bounded queue
 * when async is enabled, applies backpressure/retries, and on exhaustion or failure emits
 * a redacted structured fallback log plus failure metric instead of silently dropping
 * events or blocking all traffic.</li>
 * </ul>
 */
public final class ReliableAuditPublisher implements AuditPublisher, AutoCloseable {

	public static final int DEFAULT_QUEUE_CAPACITY = 4_096;

	public static final int DEFAULT_MAX_RETRIES = 2;

	private static final Logger FALLBACK_LOG = LoggerFactory.getLogger("sudarshan.audit.fallback");

	private final List<AuditSink> sinks;

	private final AuditRedactor redactor;

	private final StructuredAuditLogger fallbackFormatter;

	private final SecurityMetrics metrics;

	private final boolean async;

	private final int maxRetries;

	private final BlockingQueue<AuditEvent> queue;

	private final Thread worker;

	private final AtomicBoolean closed = new AtomicBoolean(false);

	private final AtomicLong failedDeliveries = new AtomicLong();

	private final AtomicLong fallbackEvents = new AtomicLong();

	public ReliableAuditPublisher(List<AuditSink> sinks, boolean async, int queueCapacity, int maxRetries,
			SecurityMetrics metrics) {
		Objects.requireNonNull(sinks, "sinks must not be null");
		if (queueCapacity < 1) {
			throw new IllegalArgumentException("queueCapacity must be at least 1");
		}
		if (maxRetries < 0) {
			throw new IllegalArgumentException("maxRetries must not be negative");
		}
		this.sinks = List.copyOf(sinks);
		this.redactor = new AuditRedactor();
		this.fallbackFormatter = new StructuredAuditLogger(this.redactor);
		this.metrics = (metrics != null) ? metrics : SecurityMetrics.NOOP;
		this.async = async;
		this.maxRetries = maxRetries;
		if (async) {
			this.queue = new ArrayBlockingQueue<>(queueCapacity);
			this.worker = new Thread(this::drainLoop, "sudarshan-audit-worker");
			this.worker.setDaemon(true);
			this.worker.start();
		}
		else {
			this.queue = null;
			this.worker = null;
		}
	}

	@Override
	public void publish(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(Objects.requireNonNull(event, "event must not be null"));
		if (this.sinks.isEmpty()) {
			emitFallback(safe, "no_sink");
			return;
		}
		if (this.async) {
			if (this.closed.get() || !this.queue.offer(safe)) {
				this.metrics.recordAuditFailure("queue_full");
				this.failedDeliveries.incrementAndGet();
				emitFallback(safe, this.closed.get() ? "publisher_closed" : "queue_full");
			}
			return;
		}
		deliverWithRetry(safe, false);
	}

	@Override
	public void publishRequired(AuditEvent event) {
		AuditEvent safe = this.redactor.redact(Objects.requireNonNull(event, "event must not be null"));
		if (this.sinks.isEmpty()) {
			this.metrics.recordAuditFailure("no_sink");
			this.failedDeliveries.incrementAndGet();
			emitFallback(safe, "no_sink_required");
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
		}
		boolean delivered = deliverWithRetry(safe, true);
		if (!delivered) {
			throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
		}
	}

	public long failedDeliveryCount() {
		return this.failedDeliveries.get();
	}

	public long fallbackEventCount() {
		return this.fallbackEvents.get();
	}

	public int pendingQueueSize() {
		return (this.queue != null) ? this.queue.size() : 0;
	}

	/**
	 * Drains queued async events cleanly before returning. Any event that fails delivery
	 * during shutdown is emitted to the redacted fallback log.
	 */
	@Override
	public void close() {
		if (!this.closed.compareAndSet(false, true)) {
			return;
		}
		if (this.worker != null) {
			this.worker.interrupt();
			try {
				this.worker.join(5_000L);
			}
			catch (InterruptedException interrupted) {
				Thread.currentThread().interrupt();
			}
			AuditEvent remaining;
			while ((remaining = this.queue.poll()) != null) {
				deliverWithRetry(remaining, false);
			}
		}
	}

	private void drainLoop() {
		while (!this.closed.get() || !this.queue.isEmpty()) {
			try {
				AuditEvent event = this.queue.poll(200L, TimeUnit.MILLISECONDS);
				if (event != null) {
					deliverWithRetry(event, false);
				}
			}
			catch (InterruptedException ignored) {
				if (this.closed.get()) {
					break;
				}
			}
		}
	}

	private boolean deliverWithRetry(AuditEvent event, boolean required) {
		boolean allSucceeded = true;
		for (AuditSink sink : this.sinks) {
			boolean sinkSucceeded = false;
			for (int attempt = 0; attempt <= this.maxRetries; attempt++) {
				try {
					sink.write(event);
					sinkSucceeded = true;
					break;
				}
				catch (RuntimeException failure) {
					if (attempt == this.maxRetries) {
						this.failedDeliveries.incrementAndGet();
						this.metrics.recordAuditFailure("sink_write");
					}
				}
			}
			if (!sinkSucceeded) {
				allSucceeded = false;
				emitFallback(event, required ? "required_sink_failed" : "sink_failed");
			}
		}
		return allSucceeded;
	}

	private void emitFallback(AuditEvent event, String reason) {
		this.fallbackEvents.incrementAndGet();
		FALLBACK_LOG.error("audit_fallback reason={} event={}", reason, this.fallbackFormatter.toJson(event));
	}

}
