package com.shvmpk.sudarshan.multitenancy.persistence;

import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.core.tenant.TenantRecord;

/**
 * Persistence SPI for framework-owned tenant metadata.
 */
public interface TenantRepository {

	TenantRecord save(TenantRecord record);

	Optional<TenantRecord> findById(String tenantId);

	List<TenantRecord> findAll();

	boolean delete(String tenantId);

}
