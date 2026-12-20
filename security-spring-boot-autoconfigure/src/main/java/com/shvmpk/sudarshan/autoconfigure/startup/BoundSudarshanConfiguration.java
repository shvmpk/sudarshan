package com.shvmpk.sudarshan.autoconfigure.startup;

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

/**
 * All typed Sudarshan configuration bound before conditional beans are created.
 */
public record BoundSudarshanConfiguration(SudarshanSecurityProperties root, ProviderProperties provider,
		KeycloakProperties keycloak, KeycloakAdminProperties keycloakAdmin, JwtProperties jwt,
		OAuth2Properties oauth2, OidcProperties oidc, SsoProperties sso, FederationProperties federation,
		CorsProperties cors, ApiProperties api, OpenApiProperties openApi,
		AuthorizationProperties authorization, RbacProperties rbac, GroupsProperties groups,
		PermissionsProperties permissions, AnnotationsProperties annotations, AbacProperties abac,
		IdentityManagementProperties identityManagement, AuditProperties audit, MetricsProperties metrics,
		TracingProperties tracing, MfaProperties mfa, PolicyProperties policy, MultitenancyProperties multitenancy,
		OpaIntegrationProperties opa, RedisIntegrationProperties redis) {
}
