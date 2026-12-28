package com.shvmpk.sudarshan.multitenancy.lifecycle;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationStrategy;
import com.shvmpk.sudarshan.core.tenant.TenantRecord;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;
import com.shvmpk.sudarshan.multitenancy.persistence.TenantRepository;

/**
 * Validated tenant registration and lifecycle service.
 *
 * <p>
 * Enforces unique tenant registration, rejects sensitive configuration keys, keeps
 * isolation mode immutable after creation, and manages status transitions
 * ({@code ACTIVE}, {@code SUSPENDED}, {@code DEACTIVATED}).
 * </p>
 */
public final class TenantLifecycleService {

	private final TenantRepository repository;

	private final TenantIsolationStrategy isolationStrategy;

	private final Clock clock;

	public TenantLifecycleService(TenantRepository repository, TenantIsolationStrategy isolationStrategy, Clock clock) {
		this.repository = Objects.requireNonNull(repository, "repository must not be null");
		this.isolationStrategy = Objects.requireNonNull(isolationStrategy, "isolationStrategy must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public TenantRecord register(String tenantId, String displayName, Optional<String> realmName,
			Optional<String> clientId, Optional<String> idpAlias, Map<String, Object> config) {
		TenantContext context = TenantContext.of(tenantId);
		if (this.repository.findById(context.tenantId()).isPresent()) {
			throw new SudarshanException(SecurityErrorCode.CONFLICT);
		}
		rejectSensitiveKeys(config);
		String isolationKey = this.isolationStrategy.resolveIsolationKey(context);
		Instant now = this.clock.instant();
		TenantRecord record = new TenantRecord(context.tenantId(), displayName, TenantStatus.ACTIVE, realmName,
				clientId, idpAlias, this.isolationStrategy.mode(), isolationKey, config, now, now);
		return this.repository.save(record);
	}

	public TenantRecord update(String tenantId, String displayName, Optional<String> realmName,
			Optional<String> clientId, Optional<String> idpAlias, Map<String, Object> config) {
		TenantRecord existing = require(tenantId);
		rejectSensitiveKeys(config);
		TenantRecord updated = new TenantRecord(existing.tenantId(), displayName, existing.status(), realmName,
				clientId, idpAlias, existing.isolationMode(), existing.isolationKey(), config, existing.createdAt(),
				this.clock.instant());
		return this.repository.save(updated);
	}

	public TenantRecord transitionStatus(String tenantId, TenantStatus targetStatus) {
		Objects.requireNonNull(targetStatus, "targetStatus must not be null");
		TenantRecord existing = require(tenantId);
		TenantRecord updated = new TenantRecord(existing.tenantId(), existing.displayName(), targetStatus,
				existing.realmName(), existing.clientId(), existing.idpAlias(), existing.isolationMode(),
				existing.isolationKey(), existing.config(), existing.createdAt(), this.clock.instant());
		return this.repository.save(updated);
	}

	public Optional<TenantRecord> find(String tenantId) {
		return this.repository.findById(tenantId);
	}

	public List<TenantRecord> listAll() {
		return this.repository.findAll();
	}

	public boolean delete(String tenantId) {
		return this.repository.delete(tenantId);
	}

	public void assertActiveIfRegistered(TenantContext tenant) {
		Optional<TenantRecord> record = this.repository.findById(tenant.tenantId());
		if (record.isPresent() && record.get().status() != TenantStatus.ACTIVE) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
	}

	private TenantRecord require(String tenantId) {
		return this.repository.findById(tenantId)
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND));
	}

	private static void rejectSensitiveKeys(Map<String, Object> config) {
		Objects.requireNonNull(config, "config must not be null");
		for (String key : config.keySet()) {
			String lower = key.toLowerCase(java.util.Locale.ROOT);
			if (lower.contains("secret") || lower.contains("password") || lower.contains("token")
					|| lower.contains("privatekey") || lower.contains("private_key")) {
				throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED);
			}
		}
	}

}
