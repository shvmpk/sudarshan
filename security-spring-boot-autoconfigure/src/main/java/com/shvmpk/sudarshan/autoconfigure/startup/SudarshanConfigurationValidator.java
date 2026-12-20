package com.shvmpk.sudarshan.autoconfigure.startup;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties.Client;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties.Strategy;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties.PolicyProvider;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties.PolicyStorageType;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

/**
 * Validates bound Sudarshan configuration before feature beans are created.
 *
 * <p>Already-active Jakarta validation groups are evaluated first, followed by
 * cross-property startup rules and missing-module checks. Every message is
 * sanitized: rejected values, credentials, and URLs never appear in the
 * output.</p>
 */
public final class SudarshanConfigurationValidator {

	/** Datasource URL property checked for storage-backed features. */
	public static final String DATASOURCE_URL_PROPERTY = "spring.datasource.url";

	private static final String AUTHORIZATION_MODULE = "security-authorization";

	private static final String AUTHORIZATION_MODULE_CLASS = "com.shvmpk.sudarshan.authorization.AuthorizationModule";

	private static final String ABAC_MODULE = "security-abac";

	private static final String ABAC_MODULE_CLASS = "com.shvmpk.sudarshan.abac.AbacModule";

	private static final String KEYCLOAK_MODULE = "security-keycloak";

	private static final String KEYCLOAK_MODULE_CLASS = "com.shvmpk.sudarshan.keycloak.KeycloakModule";

	private static final String AUDIT_MODULE = "security-audit";

	private static final String AUDIT_MODULE_CLASS = "com.shvmpk.sudarshan.audit.AuditModule";

	private static final String POLICY_MODULE = "security-policy";

	private static final String POLICY_MODULE_CLASS = "com.shvmpk.sudarshan.policy.PolicyModule";

	private static final String MULTITENANCY_MODULE = "security-multitenancy";

	private static final String MULTITENANCY_MODULE_CLASS = "com.shvmpk.sudarshan.multitenancy.MultitenancyModule";

	private static final String MICROMETER_METRICS_CLASS = "io.micrometer.core.instrument.MeterRegistry";

	private static final String MICROMETER_TRACING_CLASS = "io.micrometer.tracing.Tracer";

	private static final String SPRING_DATA_REDIS_CLASS = "org.springframework.data.redis.connection.RedisConnectionFactory";

	private final Predicate<String> classPresence;

	private final Validator validator;

	/**
	 * Creates a validator that checks class presence using the thread context
	 * class loader.
	 */
	public SudarshanConfigurationValidator() {
		this(name -> ClassUtils.isPresent(name, null));
	}

	/**
	 * Creates a validator with an explicit class-presence check.
	 * @param classPresence returns {@code true} when a class name is available
	 */
	public SudarshanConfigurationValidator(Predicate<String> classPresence) {
		this.classPresence = Objects.requireNonNull(classPresence, "classPresence must not be null");
		this.validator = Validation.buildDefaultValidatorFactory().getValidator();
	}

	/**
	 * Validates the bound configuration.
	 * @param configuration bound configuration
	 * @param environment current environment
	 * @param beanPresence returns {@code true} when a bean of the given type is
	 * registered
	 * @return sanitized validation messages; empty when startup is safe
	 */
	public List<String> validate(BoundSudarshanConfiguration configuration, Environment environment,
			Predicate<Class<?>> beanPresence) {
		Objects.requireNonNull(configuration, "configuration must not be null");
		Objects.requireNonNull(environment, "environment must not be null");
		Objects.requireNonNull(beanPresence, "beanPresence must not be null");
		List<String> errors = new ArrayList<>();
		validateActiveJakartaGroups(configuration, errors);
		validateCrossPropertyRules(configuration, environment, beanPresence, errors);
		validateKeycloakClientRegistrations(configuration, errors);
		validateApiPublicPaths(configuration, errors);
		validateRequiredModules(configuration, errors);
		return List.copyOf(new LinkedHashSet<>(errors));
	}

	private void validateActiveJakartaGroups(BoundSudarshanConfiguration configuration, List<String> errors) {
		List<Class<?>> groups = new ArrayList<>();
		groups.add(ValidationGroups.Basic.class);
		if (configuration.identityManagement().isEnabled()) {
			groups.add(ValidationGroups.IdentityManagement.class);
		}
		if (configuration.policy().isEnabled()) {
			groups.add(ValidationGroups.Policy.class);
		}
		if (configuration.multitenancy().isEnabled()) {
			groups.add(ValidationGroups.Multitenancy.class);
			Strategy strategy = configuration.multitenancy().getStrategy();
			if (strategy == Strategy.TOKEN_CLAIMS) {
				groups.add(ValidationGroups.MultitenancyTokenClaims.class);
			}
			else if (strategy == Strategy.SUBDOMAIN) {
				groups.add(ValidationGroups.MultitenancySubdomain.class);
			}
			else if (strategy == Strategy.HEADER) {
				groups.add(ValidationGroups.MultitenancyHeader.class);
			}
		}
		if (configuration.opa().isEnabled()) {
			groups.add(ValidationGroups.OpaIntegration.class);
		}
		if (configuration.redis().isEnabled()) {
			groups.add(ValidationGroups.RedisIntegration.class);
		}
		Class<?>[] activeGroups = groups.toArray(Class<?>[]::new);
		for (Object properties : boundProperties(configuration)) {
			errors.addAll(this.validator.validate(properties, activeGroups)
				.stream()
				.map(ConstraintViolation::getMessage)
				.sorted()
				.collect(Collectors.toList()));
		}
	}

	private void validateCrossPropertyRules(BoundSudarshanConfiguration configuration, Environment environment,
			Predicate<Class<?>> beanPresence, List<String> errors) {
		boolean authorizationEnabled = configuration.authorization().isEnabled();
		if (configuration.rbac().isEnabled() && !authorizationEnabled) {
			errors.add(ValidationMessages.RBAC_REQUIRES_AUTHORIZATION);
		}
		if (configuration.groups().isEnabled() && !authorizationEnabled) {
			errors.add(ValidationMessages.GROUPS_REQUIRES_AUTHORIZATION);
		}
		if (configuration.permissions().isEnabled() && !authorizationEnabled) {
			errors.add(ValidationMessages.PERMISSIONS_REQUIRES_AUTHORIZATION);
		}
		if (configuration.annotations().isEnabled() && !authorizationEnabled) {
			errors.add(ValidationMessages.ANNOTATIONS_REQUIRES_AUTHORIZATION);
		}
		if (configuration.abac().isEnabled() && !authorizationEnabled) {
			errors.add(ValidationMessages.ABAC_REQUIRES_AUTHORIZATION);
		}

		Strategy strategy = configuration.multitenancy().getStrategy();
		if (configuration.multitenancy().isEnabled() && strategy == Strategy.CUSTOM
				&& !beanPresence.test(TenantResolver.class)) {
			errors.add(ValidationMessages.MULTITENANCY_CUSTOM_REQUIRES_TENANT_RESOLVER);
		}

		PolicyProvider policyProvider = configuration.policy().getProvider();
		if (policyProvider == PolicyProvider.OPA
				&& (!configuration.policy().isEnabled() || !configuration.opa().isEnabled())) {
			errors.add(ValidationMessages.POLICY_PROVIDER_OPA_REQUIRES_INTEGRATION);
		}
		if (configuration.policy().isEnabled() && policyProvider == PolicyProvider.CUSTOM
				&& !beanPresence.test(PolicyEngine.class)) {
			errors.add(ValidationMessages.POLICY_CUSTOM_REQUIRES_ENGINE);
		}
		PolicyStorageType storage = configuration.policy().getStorage();
		if (configuration.policy().isEnabled() && storage == PolicyStorageType.CUSTOM
				&& !beanPresence.test(PolicyStorage.class)) {
			errors.add(ValidationMessages.POLICY_CUSTOM_STORAGE_REQUIRES_STORAGE);
		}
		if (configuration.policy().isEnabled() && storage == PolicyStorageType.JPA
				&& !datasourceConfigured(environment, beanPresence)) {
			errors.add(ValidationMessages.POLICY_JPA_STORAGE_REQUIRES_DATASOURCE);
		}

		if (configuration.audit().isPersistent() && !configuration.audit().isEnabled()) {
			errors.add(ValidationMessages.AUDIT_PERSISTENT_REQUIRES_AUDIT_ENABLED);
		}
		if (configuration.audit().isAsync() && !configuration.audit().isEnabled()) {
			errors.add(ValidationMessages.AUDIT_ASYNC_REQUIRES_AUDIT_ENABLED);
		}
		if (configuration.audit().isEnabled() && configuration.audit().isPersistent()
				&& !datasourceConfigured(environment, beanPresence) && !beanPresence.test(AuditSink.class)) {
			errors.add(ValidationMessages.AUDIT_PERSISTENT_REQUIRES_STORE);
		}
	}

	private void validateKeycloakClientRegistrations(BoundSudarshanConfiguration configuration, List<String> errors) {
		Map<String, String> effectiveJwkSetUriByIssuer = new HashMap<>();
		String primaryIssuer = configuration.keycloak().getIssuerUri();
		if (primaryIssuer != null && !primaryIssuer.isBlank()) {
			effectiveJwkSetUriByIssuer.put(primaryIssuer.trim(), configuration.jwt().getJwkSetUri());
		}
		boolean valid = true;
		for (Client client : configuration.keycloak().getClients()) {
			if (client == null || isBlank(client.getRealm()) || isBlank(client.getClientId())
					|| !isValidHttpUrl(client.getIssuerUri())) {
				valid = false;
				continue;
			}
			if (client.getJwkSetUri() != null && !isValidHttpUrl(client.getJwkSetUri())) {
				valid = false;
			}
			for (String audience : client.getAudiences()) {
				if (audience == null || audience.isBlank()) {
					valid = false;
				}
			}
			String issuer = client.getIssuerUri().trim();
			String effectiveJwkSetUri = (client.getJwkSetUri() != null) ? client.getJwkSetUri()
					: configuration.jwt().getJwkSetUri();
			if (!effectiveJwkSetUriByIssuer.containsKey(issuer)) {
				effectiveJwkSetUriByIssuer.put(issuer, effectiveJwkSetUri);
			}
			else if (!Objects.equals(effectiveJwkSetUriByIssuer.get(issuer), effectiveJwkSetUri)) {
				valid = false;
			}
		}
		if (!valid) {
			errors.add(ValidationMessages.KEYCLOAK_CLIENT_REGISTRATION_INVALID);
		}
	}

	private void validateApiPublicPaths(BoundSudarshanConfiguration configuration, List<String> errors) {
		for (String path : configuration.api().getPublicPaths()) {
			if (!isValidPublicPath(path)) {
				errors.add(ValidationMessages.API_PUBLIC_PATHS_INVALID);
				return;
			}
		}
	}

	private static boolean isValidPublicPath(String path) {
		if (path == null || path.isBlank() || !path.startsWith("/") || "/*".equals(path) || "/**".equals(path)) {
			return false;
		}
		if (path.contains("..") || path.contains("//") || path.contains("?") || path.contains("#")) {
			return false;
		}
		for (int i = 0; i < path.length(); i++) {
			char ch = path.charAt(i);
			if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
				return false;
			}
		}
		return true;
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	private static boolean isValidHttpUrl(String value) {
		if (isBlank(value)) {
			return false;
		}
		try {
			URI uri = URI.create(value.trim());
			String scheme = uri.getScheme();
			return uri.isAbsolute() && ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
					&& uri.getHost() != null && !uri.getHost().isBlank()
					&& uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null;
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	private void validateRequiredModules(BoundSudarshanConfiguration configuration, List<String> errors) {
		List<ModuleRequirement> requirements = List.of(
				new ModuleRequirement("RBAC authorization", "enterprise.security.authorization.rbac.enabled",
						configuration.rbac().isEnabled(), AUTHORIZATION_MODULE, AUTHORIZATION_MODULE_CLASS),
				new ModuleRequirement("group authorization", "enterprise.security.authorization.groups.enabled",
						configuration.groups().isEnabled(), AUTHORIZATION_MODULE, AUTHORIZATION_MODULE_CLASS),
				new ModuleRequirement("permission management",
						"enterprise.security.authorization.permissions.enabled",
						configuration.permissions().isEnabled(), AUTHORIZATION_MODULE, AUTHORIZATION_MODULE_CLASS),
				new ModuleRequirement("authorization annotations",
						"enterprise.security.authorization.annotations.enabled",
						configuration.annotations().isEnabled(), AUTHORIZATION_MODULE, AUTHORIZATION_MODULE_CLASS),
				new ModuleRequirement("ABAC", "enterprise.security.authorization.abac.enabled",
						configuration.abac().isEnabled(), ABAC_MODULE, ABAC_MODULE_CLASS),
				new ModuleRequirement("identity management", "enterprise.security.identity-management.enabled",
						configuration.identityManagement().isEnabled(), KEYCLOAK_MODULE, KEYCLOAK_MODULE_CLASS),
				new ModuleRequirement("audit", "enterprise.security.audit.enabled",
						configuration.audit().isEnabled(), AUDIT_MODULE, AUDIT_MODULE_CLASS),
				new ModuleRequirement("policy management", "enterprise.security.policy.enabled",
						configuration.policy().isEnabled(), POLICY_MODULE, POLICY_MODULE_CLASS),
				new ModuleRequirement("multi-tenancy", "enterprise.security.multitenancy.enabled",
						configuration.multitenancy().isEnabled(), MULTITENANCY_MODULE, MULTITENANCY_MODULE_CLASS),
				new ModuleRequirement("MFA", "enterprise.security.mfa.enabled", configuration.mfa().isEnabled(),
						KEYCLOAK_MODULE, KEYCLOAK_MODULE_CLASS),
				new ModuleRequirement("SSO", "enterprise.security.authentication.sso.enabled",
						configuration.sso().isEnabled(), KEYCLOAK_MODULE, KEYCLOAK_MODULE_CLASS),
				new ModuleRequirement("identity federation", "enterprise.security.authentication.federation.enabled",
						configuration.federation().isEnabled(), KEYCLOAK_MODULE, KEYCLOAK_MODULE_CLASS),
				new ModuleRequirement("metrics", "enterprise.security.observability.metrics.enabled",
						configuration.metrics().isEnabled(), "micrometer-core", MICROMETER_METRICS_CLASS),
				new ModuleRequirement("distributed tracing", "enterprise.security.observability.tracing.enabled",
						configuration.tracing().isEnabled(), "micrometer-tracing", MICROMETER_TRACING_CLASS),
				new ModuleRequirement("OPA integration", "enterprise.security.integrations.opa.enabled",
						configuration.opa().isEnabled(), POLICY_MODULE, POLICY_MODULE_CLASS),
				new ModuleRequirement("Redis integration", "enterprise.security.integrations.redis.enabled",
						configuration.redis().isEnabled(), "spring-data-redis", SPRING_DATA_REDIS_CLASS));
		for (ModuleRequirement requirement : requirements) {
			if (requirement.enabled() && !this.classPresence.test(requirement.className())) {
				errors.add(ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
					.replace("{feature}", requirement.feature())
					.replace("{property}", requirement.property())
					.replace("{module}", requirement.module())
					.replace("{className}", requirement.className()));
			}
		}
	}

	private boolean datasourceConfigured(Environment environment, Predicate<Class<?>> beanPresence) {
		String url = environment.getProperty(DATASOURCE_URL_PROPERTY);
		return (url != null && !url.isBlank()) || beanPresence.test(DataSource.class);
	}

	private static List<Object> boundProperties(BoundSudarshanConfiguration configuration) {
		return List.of(configuration.root(), configuration.provider(), configuration.keycloak(),
				configuration.keycloakAdmin(), configuration.jwt(), configuration.oauth2(), configuration.oidc(),
				configuration.sso(), configuration.federation(), configuration.cors(), configuration.api(),
				configuration.openApi(), configuration.authorization(),
				configuration.rbac(), configuration.groups(), configuration.permissions(),
				configuration.annotations(), configuration.abac(), configuration.identityManagement(),
				configuration.audit(), configuration.metrics(), configuration.tracing(), configuration.mfa(),
				configuration.policy(), configuration.multitenancy(), configuration.opa(), configuration.redis());
	}

	private record ModuleRequirement(String feature, String property, boolean enabled, String module,
			String className) {
	}

}
