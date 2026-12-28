package com.shvmpk.sudarshan.audit.persistence;

import java.util.Objects;

import javax.sql.DataSource;

import org.flywaydb.core.Flyway;

/**
 * Runs feature-scoped Flyway migrations for Sudarshan persistent audit tables.
 */
public final class AuditMigrationRunner {

	public static final String MIGRATION_LOCATION = "classpath:db/migration/sudarshan/audit";

	public static final String HISTORY_TABLE = "sudarshan_audit_flyway_history";

	private final DataSource dataSource;

	public AuditMigrationRunner(DataSource dataSource) {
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
