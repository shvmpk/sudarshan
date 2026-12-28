package com.shvmpk.sudarshan.multitenancy.persistence;

import java.util.Objects;

import javax.sql.DataSource;

import org.flywaydb.core.Flyway;

/**
 * Runs feature-scoped Flyway migrations for Sudarshan tenant metadata.
 */
public final class TenantMigrationRunner {

	public static final String MIGRATION_LOCATION = "classpath:db/migration/sudarshan/multitenancy";

	public static final String HISTORY_TABLE = "sudarshan_tenant_flyway_history";

	private final DataSource dataSource;

	public TenantMigrationRunner(DataSource dataSource) {
		this.dataSource = Objects.requireNonNull(dataSource, "dataSource must not be null");
	}

	public void migrate() {
		Flyway.configure()
			.dataSource(this.dataSource)
			.locations(MIGRATION_LOCATION)
			.table(HISTORY_TABLE)
			.baselineOnMigrate(true)
			.baselineVersion("0")
			.validateOnMigrate(true)
			.load()
			.migrate();
	}

}
