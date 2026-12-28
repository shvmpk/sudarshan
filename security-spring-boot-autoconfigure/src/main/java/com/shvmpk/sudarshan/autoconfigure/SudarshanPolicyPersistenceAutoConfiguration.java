package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.util.Optional;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.policy.persistence.JpaPolicyPersistenceSupport;
import com.shvmpk.sudarshan.policy.persistence.JpaPolicyStorage;
import com.shvmpk.sudarshan.policy.persistence.PolicyMigrationRunner;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.beans.factory.ObjectProvider;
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
 * Isolated auto-configuration for JPA/Flyway-backed policy storage.
 *
 * <p>
 * Loaded only when policy management is enabled, {@code policy.storage=jpa}, and
 * JPA/Flyway/policy classes are present on the classpath. Runs migrations in a
 * feature-scoped history table and builds an isolated persistence unit managing only
 * Sudarshan policy entities.
 * </p>
 */
@AutoConfiguration(before = SudarshanOptionalFeatureAutoConfiguration.class, after = SudarshanAutoConfiguration.class,
		afterName = "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration")
@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = { "com.shvmpk.sudarshan.policy.PolicyModule", "jakarta.persistence.EntityManagerFactory",
		"org.flywaydb.core.Flyway", "org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean" })
public class SudarshanPolicyPersistenceAutoConfiguration {

	@Bean
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "storage", havingValue = "jpa")
	@ConditionalOnBean(DataSource.class)
	@ConditionalOnMissingBean(name = "sudarshanPolicyMigrationRunner")
	PolicyMigrationRunner sudarshanPolicyMigrationRunner(DataSource dataSource) {
		PolicyMigrationRunner runner = new PolicyMigrationRunner(dataSource);
		runner.migrate();
		return runner;
	}

	@Bean(name = "sudarshanPolicyEntityManagerFactory")
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "storage", havingValue = "jpa")
	@ConditionalOnBean({ DataSource.class, PolicyMigrationRunner.class })
	@ConditionalOnMissingBean(name = "sudarshanPolicyEntityManagerFactory")
	LocalContainerEntityManagerFactoryBean sudarshanPolicyEntityManagerFactory(DataSource dataSource,
			PolicyMigrationRunner ignoredMigrationOrder) {
		return JpaPolicyPersistenceSupport.createEntityManagerFactoryBean(dataSource);
	}

	@Bean(name = "sudarshanPolicyTransactionManager")
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "storage", havingValue = "jpa")
	@ConditionalOnBean(name = "sudarshanPolicyEntityManagerFactory")
	@ConditionalOnMissingBean(name = "sudarshanPolicyTransactionManager")
	JpaTransactionManager sudarshanPolicyTransactionManager(
			@Qualifier("sudarshanPolicyEntityManagerFactory") EntityManagerFactory entityManagerFactory) {
		return JpaPolicyPersistenceSupport.createTransactionManager(entityManagerFactory);
	}

	@Bean
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "storage", havingValue = "jpa")
	@ConditionalOnBean(name = { "sudarshanPolicyEntityManagerFactory", "sudarshanPolicyTransactionManager" })
	@ConditionalOnMissingBean(PolicyStorage.class)
	PolicyStorage jpaPolicyStorage(
			@Qualifier("sudarshanPolicyEntityManagerFactory") EntityManagerFactory entityManagerFactory,
			@Qualifier("sudarshanPolicyTransactionManager") PlatformTransactionManager transactionManager,
			ObjectProvider<Clock> clocks,
			ObjectProvider<com.shvmpk.sudarshan.core.tenant.TenantContextAccessor> tenantAccessors) {
		Clock clock = clocks.getIfAvailable();
		com.shvmpk.sudarshan.core.tenant.TenantContextAccessor accessor = tenantAccessors.getIfAvailable();
		return new JpaPolicyStorage(entityManagerFactory, transactionManager,
				(clock != null) ? clock : Clock.systemUTC(),
				(accessor != null) ? () -> accessor.current().map(TenantContext::tenantId) : Optional::empty);
	}

}
