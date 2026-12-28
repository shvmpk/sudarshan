package com.shvmpk.sudarshan.autoconfigure.startup;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.autoconfigure.config.AbacProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AnnotationsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.ApiProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuditProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuthorizationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.CorsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.FederationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.GroupsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.IdentityManagementProperties;
import com.shvmpk.sudarshan.autoconfigure.config.JwtProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakAdminProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MetricsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MfaProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OAuth2Properties;
import com.shvmpk.sudarshan.autoconfigure.config.OidcProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OpaIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OpenApiProperties;
import com.shvmpk.sudarshan.autoconfigure.config.PermissionsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties;
import com.shvmpk.sudarshan.autoconfigure.config.ProviderProperties;
import com.shvmpk.sudarshan.autoconfigure.config.RbacProperties;
import com.shvmpk.sudarshan.autoconfigure.config.RedisIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SsoProperties;
import com.shvmpk.sudarshan.autoconfigure.config.SudarshanSecurityProperties;
import com.shvmpk.sudarshan.autoconfigure.config.TracingProperties;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

/**
 * Binds every typed configuration class before feature beans are instantiated.
 *
 * <p>
 * Binding failures are translated into sanitized messages. The original
 * {@link BindException} is deliberately not attached because it can contain the rejected
 * user-supplied value.
 * </p>
 */
public final class SudarshanConfigurationBinder {

	private SudarshanConfigurationBinder() {
	}

	/**
	 * Binds all typed Sudarshan configuration from the environment.
	 * @param environment current environment, including preset defaults
	 * @return bound configuration
	 * @throws SudarshanConfigurationException when a property cannot be bound
	 */
	public static BoundSudarshanConfiguration bind(Environment environment) {
		Binder binder = Binder.get(environment);
		try {
			return new BoundSudarshanConfiguration(
					binder.bindOrCreate("enterprise.security", SudarshanSecurityProperties.class),
					binder.bindOrCreate("enterprise.security.provider", ProviderProperties.class),
					binder.bindOrCreate("enterprise.security.keycloak", KeycloakProperties.class),
					binder.bindOrCreate("enterprise.security.keycloak.admin", KeycloakAdminProperties.class),
					binder.bindOrCreate("enterprise.security.jwt", JwtProperties.class),
					binder.bindOrCreate("enterprise.security.authentication.oauth2", OAuth2Properties.class),
					binder.bindOrCreate("enterprise.security.authentication.oidc", OidcProperties.class),
					binder.bindOrCreate("enterprise.security.authentication.sso", SsoProperties.class),
					binder.bindOrCreate("enterprise.security.authentication.federation", FederationProperties.class),
					binder.bindOrCreate("enterprise.security.cors", CorsProperties.class),
					binder.bindOrCreate("enterprise.security.api", ApiProperties.class),
					binder.bindOrCreate("enterprise.security.openapi", OpenApiProperties.class),
					binder.bindOrCreate("enterprise.security.authorization", AuthorizationProperties.class),
					binder.bindOrCreate("enterprise.security.authorization.rbac", RbacProperties.class),
					binder.bindOrCreate("enterprise.security.authorization.groups", GroupsProperties.class),
					binder.bindOrCreate("enterprise.security.authorization.permissions", PermissionsProperties.class),
					binder.bindOrCreate("enterprise.security.authorization.annotations", AnnotationsProperties.class),
					binder.bindOrCreate("enterprise.security.authorization.abac", AbacProperties.class),
					binder.bindOrCreate("enterprise.security.identity-management", IdentityManagementProperties.class),
					binder.bindOrCreate("enterprise.security.audit", AuditProperties.class),
					binder.bindOrCreate("enterprise.security.observability.metrics", MetricsProperties.class),
					binder.bindOrCreate("enterprise.security.observability.tracing", TracingProperties.class),
					binder.bindOrCreate("enterprise.security.mfa", MfaProperties.class),
					binder.bindOrCreate("enterprise.security.policy", PolicyProperties.class),
					binder.bindOrCreate("enterprise.security.multitenancy", MultitenancyProperties.class),
					binder.bindOrCreate("enterprise.security.integrations.opa", OpaIntegrationProperties.class),
					binder.bindOrCreate("enterprise.security.integrations.redis", RedisIntegrationProperties.class));
		}
		catch (BindException ex) {
			throw new SudarshanConfigurationException(bindingMessage(ex));
		}
	}

	static String bindingMessage(BindException ex) {
		String name = (ex.getName() != null) ? ex.getName().toString() : null;
		if (name != null) {
			switch (name) {
				case "enterprise.security.preset" -> {
					return ValidationMessages.INVALID_PRESET_VALUE;
				}
				case "enterprise.security.provider.type" -> {
					return ValidationMessages.INVALID_PROVIDER_TYPE_VALUE;
				}
				case "enterprise.security.multitenancy.strategy" -> {
					return ValidationMessages.INVALID_MULTITENANCY_STRATEGY_VALUE;
				}
				case "enterprise.security.multitenancy.isolation" -> {
					return ValidationMessages.INVALID_MULTITENANCY_ISOLATION_VALUE;
				}
				case "enterprise.security.policy.provider" -> {
					return ValidationMessages.INVALID_POLICY_PROVIDER_VALUE;
				}
				case "enterprise.security.policy.storage" -> {
					return ValidationMessages.INVALID_POLICY_STORAGE_VALUE;
				}
				case "enterprise.security.api.csrf-mode" -> {
					return ValidationMessages.INVALID_CSRF_MODE_VALUE;
				}
				default -> {
					if (name.startsWith("enterprise.security.")) {
						return "Invalid value for " + name
								+ "; check the documented property type and supported values in the Sudarshan configuration reference";
					}
				}
			}
		}
		return "Invalid enterprise.security configuration; check property names, types, and supported values";
	}

}
