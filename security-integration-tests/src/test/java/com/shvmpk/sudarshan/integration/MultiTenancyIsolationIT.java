package com.shvmpk.sudarshan.integration;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantRecord;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.multitenancy.TenantContextHolder;
import com.shvmpk.sudarshan.multitenancy.isolation.SchemaPerTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.SharedSchemaTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantDataSourceRegistry;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantRoutingDataSource;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;
import com.shvmpk.sudarshan.multitenancy.persistence.JpaTenantPersistenceSupport;
import com.shvmpk.sudarshan.multitenancy.persistence.JpaTenantRepository;
import com.shvmpk.sudarshan.multitenancy.persistence.TenantMigrationRunner;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("integration")
class MultiTenancyIsolationIT {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	@Test
	void verifiesTenantRegistryAndAllThreeIsolationStrategiesOnPostgres() throws Exception {
		try (PostgreSQLContainer postgres = new PostgreSQLContainer(DockerImageName.parse(PinnedImages.POSTGRESQL))) {
			postgres.start();
			PGSimpleDataSource adminDs = dataSource(postgres.getJdbcUrl(), postgres.getUsername(),
					postgres.getPassword());

			// 1. Tenant metadata migration + JPA lifecycle persistence
			new TenantMigrationRunner(adminDs).migrate();
			LocalContainerEntityManagerFactoryBean emf = JpaTenantPersistenceSupport
				.createEntityManagerFactoryBean(adminDs);
			emf.afterPropertiesSet();
			try {
				JpaTransactionManager tx = JpaTenantPersistenceSupport.createTransactionManager(emf.getObject());
				JpaTenantRepository repository = new JpaTenantRepository(emf.getObject(), tx);
				TenantLifecycleService lifecycle = new TenantLifecycleService(repository,
						new SharedSchemaTenantIsolationStrategy(), Clock.fixed(NOW, ZoneOffset.UTC));
				TenantRecord alpha = lifecycle.register("alpha", "Alpha Corp", Optional.of("alpha-realm"),
						Optional.of("alpha-api"), Optional.of("oidc-alpha"), Map.of("tier", "gold"));
				assertEquals(TenantIsolationMode.SHARED_SCHEMA, alpha.isolationMode());
				assertEquals(TenantStatus.ACTIVE, lifecycle.find("alpha").orElseThrow().status());
				lifecycle.transitionStatus("alpha", TenantStatus.SUSPENDED);
				assertThrows(SudarshanException.class,
						() -> lifecycle.assertActiveIfRegistered(TenantContext.of("alpha")));
				assertTrue(lifecycle.delete("alpha"));
			}
			finally {
				emf.destroy();
			}

			// 2. Schema-per-tenant isolation on PostgreSQL
			SchemaPerTenantIsolationStrategy schemaStrategy = new SchemaPerTenantIsolationStrategy();
			String schemaA = schemaStrategy.provisionSchema(adminDs, TenantContext.of("tenant-a"));
			String schemaB = schemaStrategy.provisionSchema(adminDs, TenantContext.of("tenant-b"));
			try (Connection conn = adminDs.getConnection()) {
				schemaStrategy.applySearchPath(conn, TenantContext.of("tenant-a"));
				try (Statement st = conn.createStatement()) {
					st.execute("CREATE TABLE orders (id TEXT PRIMARY KEY, amount INT)");
					st.execute("INSERT INTO orders VALUES ('ord-a', 100)");
				}
				schemaStrategy.applySearchPath(conn, TenantContext.of("tenant-b"));
				try (Statement st = conn.createStatement()) {
					st.execute("CREATE TABLE orders (id TEXT PRIMARY KEY, amount INT)");
					st.execute("INSERT INTO orders VALUES ('ord-b', 200)");
					ResultSet rs = st.executeQuery("SELECT id FROM orders");
					assertTrue(rs.next());
					assertEquals("ord-b", rs.getString(1));
					assertTrue(!rs.next());
				}
				assertEquals("tenant_tenant_a", schemaA);
				assertEquals("tenant_tenant_b", schemaB);
			}

			// 3. Database-per-tenant routing isolation on PostgreSQL
			try (Connection conn = adminDs.getConnection(); Statement st = conn.createStatement()) {
				st.execute("CREATE DATABASE tenant_db_a");
				st.execute("CREATE DATABASE tenant_db_b");
			}
			String baseJdbc = postgres.getJdbcUrl().substring(0, postgres.getJdbcUrl().lastIndexOf('/') + 1);
			PGSimpleDataSource dsA = dataSource(baseJdbc + "tenant_db_a", postgres.getUsername(),
					postgres.getPassword());
			PGSimpleDataSource dsB = dataSource(baseJdbc + "tenant_db_b", postgres.getUsername(),
					postgres.getPassword());
			TenantDataSourceRegistry registry = new TenantDataSourceRegistry();
			registry.register("tenant-a", dsA);
			registry.register("tenant-b", dsB);
			TenantRoutingDataSource routing = new TenantRoutingDataSource(TenantContextHolder.ACCESSOR, registry);

			assertEquals(SecurityErrorCode.TENANT_RESOLUTION_FAILED,
					assertThrows(SudarshanException.class, routing::getConnection).errorCode());

			TenantContextHolder.runWith(TenantContext.of("tenant-a"), () -> {
				try (Connection c = routing.getConnection(); Statement s = c.createStatement()) {
					s.execute("CREATE TABLE ledger (entry TEXT)");
					s.execute("INSERT INTO ledger VALUES ('secret-a')");
				}
				catch (Exception ex) {
					throw new RuntimeException(ex);
				}
			});
			TenantContextHolder.runWith(TenantContext.of("tenant-b"), () -> {
				try (Connection c = routing.getConnection(); Statement s = c.createStatement()) {
					s.execute("CREATE TABLE ledger (entry TEXT)");
					ResultSet rs = s.executeQuery("SELECT count(*) FROM ledger");
					assertTrue(rs.next());
					assertEquals(0, rs.getInt(1));
				}
				catch (Exception ex) {
					throw new RuntimeException(ex);
				}
			});
			TenantContextHolder.runWith(TenantContext.of("tenant-unknown"), () -> {
				assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED,
						assertThrows(SudarshanException.class, routing::getConnection).errorCode());
			});
		}
	}

	private static PGSimpleDataSource dataSource(String url, String user, String pass) {
		PGSimpleDataSource ds = new PGSimpleDataSource();
		ds.setUrl(url);
		ds.setUser(user);
		ds.setPassword(pass);
		return ds;
	}

}
