package com.shvmpk.sudarshan.integration;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.audit.persistence.AuditMigrationRunner;
import com.shvmpk.sudarshan.audit.persistence.JpaAuditPersistenceSupport;
import com.shvmpk.sudarshan.audit.persistence.JpaAuditStore;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.integration.support.PinnedImages;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("integration")
class AuditAndObservabilityIT {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	@Test
	void postgresAuditStoreEnforcesHashChainDetectsTamperingAndAppliesRetention() throws Exception {
		try (PostgreSQLContainer postgres = new PostgreSQLContainer(DockerImageName.parse(PinnedImages.POSTGRESQL))) {
			postgres.start();
			PGSimpleDataSource dataSource = new PGSimpleDataSource();
			dataSource.setUrl(postgres.getJdbcUrl());
			dataSource.setUser(postgres.getUsername());
			dataSource.setPassword(postgres.getPassword());

			new AuditMigrationRunner(dataSource).migrate();
			LocalContainerEntityManagerFactoryBean emf = JpaAuditPersistenceSupport
				.createEntityManagerFactoryBean(dataSource);
			emf.afterPropertiesSet();
			try {
				JpaTransactionManager tx = JpaAuditPersistenceSupport.createTransactionManager(emf.getObject());
				JpaAuditStore store = new JpaAuditStore(emf.getObject(), tx);

				store.write(AuditEvent.builder(AuditCategory.AUTHENTICATION, "LOGIN", AuditOutcome.SUCCESS)
					.eventId("evt-1")
					.timestamp(NOW.minus(Duration.ofDays(100)))
					.tenantId("tenant-a")
					.actorId("alice")
					.metadata(Map.of("password", "must-be-redacted"))
					.build());
				store.write(AuditEvent.builder(AuditCategory.AUTHORIZATION, "ACCESS", AuditOutcome.DENIED)
					.eventId("evt-2")
					.timestamp(NOW.minus(Duration.ofDays(10)))
					.tenantId("tenant-b")
					.actorId("bob")
					.build());
				store.write(AuditEvent.builder(AuditCategory.POLICY, "UPDATE", AuditOutcome.SUCCESS)
					.eventId("evt-3")
					.timestamp(NOW)
					.tenantId("tenant-a")
					.actorId("admin")
					.build());

				AuditStore.AuditVerificationResult intact = store.verifyChain();
				assertTrue(intact.intact());
				assertEquals(3L, intact.checkedCount());

				// Redaction persisted
				var tenantAEvents = store
					.query(new AuditStore.AuditQuery(Optional.of("tenant-a"), Optional.empty(), Optional.empty(),
							Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), 0, 10));
				assertEquals(2, tenantAEvents.size());
				assertEquals("<redacted>", tenantAEvents.get(1).metadata().get("password"));

				// Simulate retention purge of oldest event; retained suffix remains
				// verifiable
				assertEquals(1L, store.purgeBefore(NOW.minus(Duration.ofDays(90))));
				assertTrue(store.verifyChain().intact());

				// Simulate unauthorized tampering on an existing row
				try (Connection c = dataSource.getConnection(); Statement s = c.createStatement()) {
					s.execute("UPDATE sudarshan_audit_events SET outcome = 'SUCCESS' WHERE event_id = 'evt-2'");
				}
				AuditStore.AuditVerificationResult tampered = store.verifyChain();
				assertFalse(tampered.intact());
				assertEquals(Optional.of("evt-2"), tampered.brokenEventId());
			}
			finally {
				emf.destroy();
			}
		}
	}

}
