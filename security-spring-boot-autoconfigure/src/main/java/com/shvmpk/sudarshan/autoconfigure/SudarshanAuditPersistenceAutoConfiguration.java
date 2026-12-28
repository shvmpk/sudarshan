package com.shvmpk.sudarshan.autoconfigure;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.audit.persistence.AuditMigrationRunner;
import com.shvmpk.sudarshan.audit.persistence.JpaAuditPersistenceSupport;
import com.shvmpk.sudarshan.audit.persistence.JpaAuditStore;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * Isolated JPA/Flyway auto-configuration for persistent, hash-chained audit storage.
 * Active only when {@code audit.enabled=true} and {@code audit.persistent=true}.
 */
@AutoConfiguration(before = SudarshanOptionalFeatureAutoConfiguration.class, after = SudarshanAutoConfiguration.class,
		afterName = "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration")
@ConditionalOnProperty(prefix = "enterprise.security.audit", name = { "enabled", "persistent" }, havingValue = "true")
@ConditionalOnClass(name = { "com.shvmpk.sudarshan.audit.AuditModule", "jakarta.persistence.EntityManagerFactory",
		"org.flywaydb.core.Flyway", "org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean" })
public class SudarshanAuditPersistenceAutoConfiguration {

	@Bean
	@ConditionalOnBean(DataSource.class)
	@ConditionalOnMissingBean(name = "sudarshanAuditMigrationRunner")
	AuditMigrationRunner sudarshanAuditMigrationRunner(DataSource dataSource) {
		AuditMigrationRunner runner = new AuditMigrationRunner(dataSource);
		runner.migrate();
		return runner;
	}

	@Bean(name = "sudarshanAuditEntityManagerFactory")
	@ConditionalOnBean({ DataSource.class, AuditMigrationRunner.class })
	@ConditionalOnMissingBean(name = "sudarshanAuditEntityManagerFactory")
	LocalContainerEntityManagerFactoryBean sudarshanAuditEntityManagerFactory(DataSource dataSource,
			AuditMigrationRunner ignoredMigrationOrder) {
		return JpaAuditPersistenceSupport.createEntityManagerFactoryBean(dataSource);
	}

	@Bean(name = "sudarshanAuditTransactionManager")
	@ConditionalOnBean(name = "sudarshanAuditEntityManagerFactory")
	@ConditionalOnMissingBean(name = "sudarshanAuditTransactionManager")
	JpaTransactionManager sudarshanAuditTransactionManager(
			@Qualifier("sudarshanAuditEntityManagerFactory") EntityManagerFactory entityManagerFactory) {
		return JpaAuditPersistenceSupport.createTransactionManager(entityManagerFactory);
	}

	@Bean
	@ConditionalOnBean(name = { "sudarshanAuditEntityManagerFactory", "sudarshanAuditTransactionManager" })
	@ConditionalOnMissingBean(AuditStore.class)
	AuditStore jpaAuditStore(@Qualifier("sudarshanAuditEntityManagerFactory") EntityManagerFactory entityManagerFactory,
			@Qualifier("sudarshanAuditTransactionManager") PlatformTransactionManager transactionManager) {
		return new JpaAuditStore(entityManagerFactory, transactionManager);
	}

}
