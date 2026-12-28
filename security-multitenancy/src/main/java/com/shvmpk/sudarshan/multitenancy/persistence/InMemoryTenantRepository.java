package com.shvmpk.sudarshan.multitenancy.persistence;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.shvmpk.sudarshan.core.tenant.TenantRecord;

/**
 * Thread-safe in-memory {@link TenantRepository} for tests and non-JPA setups.
 */
public final class InMemoryTenantRepository implements TenantRepository {

	private final Map<String, TenantRecord> records = new ConcurrentHashMap<>();

	@Override
	public TenantRecord save(TenantRecord record) {
		Objects.requireNonNull(record, "record must not be null");
		this.records.put(record.tenantId(), record);
		return record;
	}

	@Override
	public Optional<TenantRecord> findById(String tenantId) {
		Objects.requireNonNull(tenantId, "tenantId must not be null");
		return Optional.ofNullable(this.records.get(tenantId));
	}

	@Override
	public List<TenantRecord> findAll() {
		return this.records.values().stream().sorted(Comparator.comparing(TenantRecord::tenantId)).toList();
	}

	@Override
	public boolean delete(String tenantId) {
		Objects.requireNonNull(tenantId, "tenantId must not be null");
		return this.records.remove(tenantId) != null;
	}

}
