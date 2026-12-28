package com.shvmpk.sudarshan.policy.persistence;

import java.util.Objects;

import javax.sql.DataSource;

import org.flywaydb.core.Flyway;

/**
 * Runs feature-scoped Flyway migrations for Sudarshan policy persistence.
 *
 * <p>
 * Uses a dedicated location ({@code classpath:db/migration/sudarshan/policy}) and history
 * table ({@code sudarshan_policy_flyway_history}) so consuming applications keep full
 * ownership of their own migrations and history.
 * </p>
 */
public final class PolicyMigrationRunner {

	/** Dedicated classpath location for policy schema migrations. */
	public static final String MIGRATION_LOCATION = "classpath:db/migration/sudarshan/policy";

	/** Dedicated Flyway schema history table for policy persistence. */
	public static final String HISTORY_TABLE = "sudarshan_policy_flyway_history";

	private final DataSource dataSource;

	public PolicyMigrationRunner(DataSource dataSource) {
		this.dataSource = Objects.requireNonNull(dataSource, "dataSource must not be null");
	}

	/**
	 * Applies pending policy migrations and validates applied checksums.
	 */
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
