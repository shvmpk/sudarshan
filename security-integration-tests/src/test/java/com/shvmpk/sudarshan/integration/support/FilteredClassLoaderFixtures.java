package com.shvmpk.sudarshan.integration.support;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

import org.springframework.boot.test.context.FilteredClassLoader;

/**
 * Shared {@link FilteredClassLoader} fixtures that simulate excluded optional modules and
 * optional heavy libraries without changing Maven coordinates.
 */
public final class FilteredClassLoaderFixtures {

	/**
	 * Optional functional module packages that may be excluded by a consumer.
	 */
	public static final List<String> OPTIONAL_MODULE_PACKAGES = List.of("com.shvmpk.sudarshan.authorization.",
			"com.shvmpk.sudarshan.abac.", "com.shvmpk.sudarshan.policy.", "com.shvmpk.sudarshan.multitenancy.",
			"com.shvmpk.sudarshan.audit.");

	/**
	 * Optional third-party library packages used only by enabled optional features.
	 * Hibernate ORM is handled separately because Hibernate Validator remains required
	 * for Basic configuration validation.
	 */
	public static final List<String> OPTIONAL_LIBRARY_PACKAGES = List.of("io.micrometer.",
			"org.springframework.data.redis.", "org.flywaydb.", "jakarta.persistence.", "org.springdoc.",
			"io.swagger.");

	/**
	 * Optional module marker classes checked by startup validation by name.
	 */
	public static final List<String> OPTIONAL_MODULE_MARKER_CLASSES = List.of(
			"com.shvmpk.sudarshan.authorization.AuthorizationModule", "com.shvmpk.sudarshan.abac.AbacModule",
			"com.shvmpk.sudarshan.policy.PolicyModule", "com.shvmpk.sudarshan.multitenancy.MultitenancyModule",
			"com.shvmpk.sudarshan.audit.AuditModule");

	private static final String HIBERNATE_PACKAGE_PREFIX = "org.hibernate.";

	private static final String HIBERNATE_VALIDATOR_PACKAGE_PREFIX = "org.hibernate.validator.";

	private FilteredClassLoaderFixtures() {
	}

	/**
	 * Creates a class loader hiding all optional functional modules and optional heavy
	 * libraries while leaving Basic modules, Jakarta Validation, and Hibernate Validator
	 * available.
	 * @return filtered class loader
	 */
	public static FilteredClassLoader withoutOptionalModules() {
		Predicate<String> optionalClass = FilteredClassLoaderFixtures::isOptionalClass;
		return new FilteredClassLoader(optionalClass);
	}

	/**
	 * Creates a class loader hiding the given exact classes.
	 * @param classes classes to hide
	 * @return filtered class loader
	 */
	public static FilteredClassLoader hidingClasses(Class<?>... classes) {
		return new FilteredClassLoader(classes);
	}

	/**
	 * Creates a class loader hiding classes whose names start with any supplied package
	 * prefix.
	 * @param packagePrefixes package name prefixes (include the trailing dot)
	 * @return filtered class loader
	 */
	public static FilteredClassLoader hidingPackages(String... packagePrefixes) {
		return new FilteredClassLoader(packagePrefixes);
	}

	/**
	 * Returns every hidden package prefix, including the Hibernate ORM packages that
	 * exclude Hibernate Validator.
	 * @return immutable package prefix list
	 */
	public static List<String> hiddenPackagePrefixes() {
		List<String> prefixes = new ArrayList<>(OPTIONAL_MODULE_PACKAGES);
		prefixes.addAll(OPTIONAL_LIBRARY_PACKAGES);
		prefixes.add(HIBERNATE_PACKAGE_PREFIX);
		return List.copyOf(prefixes);
	}

	private static boolean isOptionalClass(String className) {
		if (className.startsWith("io.micrometer.context.")
				|| className.startsWith("io.micrometer.observation.contextpropagation.")) {
			return false;
		}
		if (isPrefixMatch(className, OPTIONAL_MODULE_PACKAGES) || isPrefixMatch(className, OPTIONAL_LIBRARY_PACKAGES)) {
			return true;
		}
		return className.startsWith(HIBERNATE_PACKAGE_PREFIX)
				&& !className.startsWith(HIBERNATE_VALIDATOR_PACKAGE_PREFIX);
	}

	private static boolean isPrefixMatch(String className, List<String> prefixes) {
		for (String prefix : prefixes) {
			if (className.startsWith(prefix)) {
				return true;
			}
		}
		return false;
	}

}
