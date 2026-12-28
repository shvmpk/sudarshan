package com.shvmpk.sudarshan.autoconfigure;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.multitenancy.persistence.JpaTenantPersistenceSupport;
import com.shvmpk.sudarshan.multitenancy.persistence.JpaTenantRepository;
import com.shvmpk.sudarshan.multitenancy.persistence.TenantMigrationRunner;
import com.shvmpk.sudarshan.multitenancy.persistence.TenantRepository;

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
 * Isolated JPA/Flyway auto-configuration for optional tenant metadata persistence.
 */
@AutoConfiguration(before = SudarshanOptionalFeatureAutoConfiguration.class, after = SudarshanAutoConfiguration.class,
		afterName = "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration")
@ConditionalOnProperty(prefix = "enterprise.security.multitenancy", name = "enabled", havingValue = "true")
@ConditionalOnClass(
		name = { "com.shvmpk.sudarshan.multitenancy.MultitenancyModule", "jakarta.persistence.EntityManagerFactory",
				"org.flywaydb.core.Flyway", "org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean" })
public class SudarshanMultitenancyPersistenceAutoConfiguration {

	@Bean
	@ConditionalOnBean(DataSource.class)
	@ConditionalOnMissingBean(name = "sudarshanTenantMigrationRunner")
	TenantMigrationRunner sudarshanTenantMigrationRunner(DataSource dataSource) {
		TenantMigrationRunner runner = new TenantMigrationRunner(dataSource);
		runner.migrate();
		return runner;
	}

	@Bean(name = "sudarshanTenantEntityManagerFactory")
	@ConditionalOnBean({ DataSource.class, TenantMigrationRunner.class })
	@ConditionalOnMissingBean(name = "sudarshanTenantEntityManagerFactory")
	LocalContainerEntityManagerFactoryBean sudarshanTenantEntityManagerFactory(DataSource dataSource,
			TenantMigrationRunner ignoredMigrationOrder) {
		return JpaTenantPersistenceSupport.createEntityManagerFactoryBean(dataSource);
	}

	@Bean(name = "sudarshanTenantTransactionManager")
	@ConditionalOnBean(name = "sudarshanTenantEntityManagerFactory")
	@ConditionalOnMissingBean(name = "sudarshanTenantTransactionManager")
	JpaTransactionManager sudarshanTenantTransactionManager(
			@Qualifier("sudarshanTenantEntityManagerFactory") EntityManagerFactory entityManagerFactory) {
		return JpaTenantPersistenceSupport.createTransactionManager(entityManagerFactory);
	}

	@Bean
	@ConditionalOnBean(name = { "sudarshanTenantEntityManagerFactory", "sudarshanTenantTransactionManager" })
	@ConditionalOnMissingBean(TenantRepository.class)
	TenantRepository jpaTenantRepository(
			@Qualifier("sudarshanTenantEntityManagerFactory") EntityManagerFactory entityManagerFactory,
			@Qualifier("sudarshanTenantTransactionManager") PlatformTransactionManager transactionManager) {
		return new JpaTenantRepository(entityManagerFactory, transactionManager);
	}

}
