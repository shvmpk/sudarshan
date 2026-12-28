package com.shvmpk.sudarshan.policy.persistence;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import javax.sql.DataSource;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;

/**
 * Creates an isolated JPA {@link EntityManagerFactory} and {@link JpaTransactionManager}
 * limited strictly to Sudarshan policy entities.
 *
 * <p>
 * Prevents feature persistence from interfering with a consuming application's own
 * {@code @EntityScan} or persistence unit.
 * </p>
 */
public final class JpaPolicyPersistenceSupport {

	/** Persistence unit name for Sudarshan policy storage. */
	public static final String PERSISTENCE_UNIT_NAME = "sudarshanPolicy";

	private JpaPolicyPersistenceSupport() {
	}

	/**
	 * Builds a validated {@link LocalContainerEntityManagerFactoryBean} managing only
	 * {@link PolicyRecordEntity} and {@link PolicyVersionEntity}.
	 * @param dataSource target PostgreSQL data source
	 * @return configured factory bean (not yet initialized unless invoked outside Spring
	 * bean lifecycle)
	 */
	public static LocalContainerEntityManagerFactoryBean createEntityManagerFactoryBean(DataSource dataSource) {
		Objects.requireNonNull(dataSource, "dataSource must not be null");
		LocalContainerEntityManagerFactoryBean factory = new LocalContainerEntityManagerFactoryBean();
		factory.setDataSource(dataSource);
		factory.setPersistenceUnitName(PERSISTENCE_UNIT_NAME);
		factory.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
		factory.setManagedTypes(org.springframework.orm.jpa.persistenceunit.PersistenceManagedTypes
			.of(PolicyRecordEntity.class.getName(), PolicyVersionEntity.class.getName()));
		Map<String, Object> properties = new HashMap<>();
		properties.put("hibernate.hbm2ddl.auto", "validate");
		properties.put("hibernate.jdbc.time_zone", "UTC");
		properties.put("hibernate.open_in_view", "false");
		factory.setJpaPropertyMap(properties);
		return factory;
	}

	/**
	 * Creates a transaction manager bound to the isolated policy persistence unit.
	 * @param entityManagerFactory policy entity manager factory
	 * @return JPA transaction manager
	 */
	public static JpaTransactionManager createTransactionManager(EntityManagerFactory entityManagerFactory) {
		return new JpaTransactionManager(
				Objects.requireNonNull(entityManagerFactory, "entityManagerFactory must not be null"));
	}

}
