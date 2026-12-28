package com.shvmpk.sudarshan.autoconfigure;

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
import com.shvmpk.sudarshan.autoconfigure.startup.SudarshanStartupValidationBeanFactoryPostProcessor;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * Root Sudarshan auto-configuration.
 *
 * <p>
 * Registers every typed configuration-properties bean and the startup validation hook.
 * The validation hook is a static bean factory post-processor so it executes before any
 * conditional feature bean is instantiated. Optional module configurations live in
 * {@link SudarshanOptionalFeatureAutoConfiguration}, which is ordered after this class
 * and guarded by property and class-name conditions.
 * </p>
 */
@AutoConfiguration(before = SudarshanOptionalFeatureAutoConfiguration.class)
@EnableConfigurationProperties({ SudarshanSecurityProperties.class, ProviderProperties.class, KeycloakProperties.class,
		KeycloakAdminProperties.class, JwtProperties.class, OAuth2Properties.class, OidcProperties.class,
		SsoProperties.class, FederationProperties.class, CorsProperties.class, ApiProperties.class,
		OpenApiProperties.class, AuthorizationProperties.class, RbacProperties.class, GroupsProperties.class,
		PermissionsProperties.class, AnnotationsProperties.class, AbacProperties.class,
		IdentityManagementProperties.class, AuditProperties.class, MetricsProperties.class, TracingProperties.class,
		MfaProperties.class, PolicyProperties.class, MultitenancyProperties.class, OpaIntegrationProperties.class,
		RedisIntegrationProperties.class })
public class SudarshanAutoConfiguration {

	/**
	 * Startup validation runs before singleton instantiation. Registered as a static bean
	 * so the post-processor is created early; applications may supply their own bean of
	 * this type to replace it.
	 * @param environment current environment
	 * @return startup validation post-processor
	 */
	@Bean
	@ConditionalOnMissingBean
	static SudarshanStartupValidationBeanFactoryPostProcessor sudarshanStartupValidationBeanFactoryPostProcessor(
			Environment environment) {
		return new SudarshanStartupValidationBeanFactoryPostProcessor(environment);
	}

}
