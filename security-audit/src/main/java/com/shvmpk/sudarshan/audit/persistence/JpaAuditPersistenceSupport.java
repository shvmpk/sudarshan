package com.shvmpk.sudarshan.audit.persistence;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import javax.sql.DataSource;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.persistenceunit.PersistenceManagedTypes;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;

/**
 * Creates an isolated JPA persistence unit limited to Sudarshan audit entities.
 */
public final class JpaAuditPersistenceSupport {

	public static final String PERSISTENCE_UNIT_NAME = "sudarshanAudit";

	private JpaAuditPersistenceSupport() {
	}

	public static LocalContainerEntityManagerFactoryBean createEntityManagerFactoryBean(DataSource dataSource) {
		Objects.requireNonNull(dataSource, "dataSource must not be null");
		LocalContainerEntityManagerFactoryBean factory = new LocalContainerEntityManagerFactoryBean();
		factory.setDataSource(dataSource);
		factory.setPersistenceUnitName(PERSISTENCE_UNIT_NAME);
		factory.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
		factory.setManagedTypes(
				PersistenceManagedTypes.of(AuditChainHeadEntity.class.getName(), AuditEventEntity.class.getName()));
		Map<String, Object> properties = new HashMap<>();
		properties.put("hibernate.hbm2ddl.auto", "validate");
		properties.put("hibernate.jdbc.time_zone", "UTC");
		properties.put("hibernate.open_in_view", "false");
		factory.setJpaPropertyMap(properties);
		return factory;
	}

	public static JpaTransactionManager createTransactionManager(EntityManagerFactory entityManagerFactory) {
		return new JpaTransactionManager(
				Objects.requireNonNull(entityManagerFactory, "entityManagerFactory must not be null"));
	}

}
