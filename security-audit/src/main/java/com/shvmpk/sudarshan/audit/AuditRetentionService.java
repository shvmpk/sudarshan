package com.shvmpk.sudarshan.audit;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Applies configurable audit retention policies by purging events older than the
 * retention cutoff.
 */
public final class AuditRetentionService {

	private static final Logger log = LoggerFactory.getLogger(AuditRetentionService.class);

	private final AuditStore store;

	private final Duration retentionPeriod;

	private final Clock clock;

	public AuditRetentionService(AuditStore store, Duration retentionPeriod, Clock clock) {
		this.store = Objects.requireNonNull(store, "store must not be null");
		this.retentionPeriod = Objects.requireNonNull(retentionPeriod, "retentionPeriod must not be null");
		if (retentionPeriod.isZero() || retentionPeriod.isNegative()) {
			throw new IllegalArgumentException("retentionPeriod must be positive");
		}
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public Duration retentionPeriod() {
		return this.retentionPeriod;
	}

	/**
	 * Purges events strictly older than {@code now - retentionPeriod}.
	 * @return number of purged records
	 */
	public long purgeExpired() {
		Instant cutoff = this.clock.instant().minus(this.retentionPeriod);
		long purged = this.store.purgeBefore(cutoff);
		log.info("Audit retention purge completed cutoff={} purgedCount={}", cutoff, purged);
		return purged;
	}

}
