package com.shvmpk.sudarshan.autoconfigure;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.shvmpk.sudarshan.abac.AbacAuthorizationContributor;
import com.shvmpk.sudarshan.abac.AbacConditionEvaluator;
import com.shvmpk.sudarshan.abac.AbacEnvironment;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.AbacAttributeResolver;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeRegistry;
import com.shvmpk.sudarshan.abac.attribute.DefaultAbacAttributeResolver;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.autoconfigure.authorization.GroupEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.authorization.KeycloakRoleGrantExtractor;
import com.shvmpk.sudarshan.autoconfigure.authorization.RbacEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.config.AuditProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakAdminProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityGroupAdminController;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityRoleAdminController;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityUserAdminController;
import com.shvmpk.sudarshan.authorization.annotations.AnnotationAuthorizationManager;
import com.shvmpk.sudarshan.authorization.annotations.DefaultMethodAuthorizationEvaluator;
import com.shvmpk.sudarshan.authorization.annotations.DefaultMethodAuthorizationRequestResolver;
import com.shvmpk.sudarshan.authorization.annotations.MethodAuthorizationEvaluator;
import com.shvmpk.sudarshan.authorization.annotations.MethodAuthorizationRequestResolver;
import com.shvmpk.sudarshan.authorization.annotations.MethodPrincipalResolver;
import com.shvmpk.sudarshan.authorization.annotations.RequireAnyRole;
import com.shvmpk.sudarshan.authorization.annotations.RequireGroup;
import com.shvmpk.sudarshan.authorization.annotations.RequireOwnership;
import com.shvmpk.sudarshan.authorization.annotations.RequirePermission;
import com.shvmpk.sudarshan.authorization.groups.DefaultGroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.EndpointGroupRule;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.groups.GroupMembershipSource;
import com.shvmpk.sudarshan.authorization.groups.GroupPermissionGrantSource;
import com.shvmpk.sudarshan.authorization.groups.GroupRoleGrantSource;
import com.shvmpk.sudarshan.authorization.ownership.OwnershipAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.DefaultPermissionRegistry;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.permissions.PermissionAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.DefaultRoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.EndpointRoleRule;
import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationContributor;
import com.shvmpk.sudarshan.authorization.rbac.RoleAuthorizationGuard;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrantSource;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.authorization.rbac.RolePermissionGrantSource;
import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.DefaultAuthorizationCoordinator;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakIdentityManagementClient;
import com.shvmpk.sudarshan.policy.DefaultPolicyEngine;
import com.shvmpk.sudarshan.policy.PolicyAuthorizationContributor;
import com.shvmpk.sudarshan.policy.PolicyManager;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.aop.Pointcut;
import org.springframework.aop.support.ComposablePointcut;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Role;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.method.AuthorizationInterceptorsOrder;
import org.springframework.security.authorization.method.AuthorizationManagerBeforeMethodInterceptor;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.Authentication;

/**
 * Optional feature auto-configuration containers.
 *
 * <p>Runs after {@link SudarshanAutoConfiguration} so configuration-properties
 * registration and startup validation are established first. Every nested
 * configuration is isolated behind both an enabling property condition and a
 * class-name condition, so disabled features and absent optional modules
 * register no beans. Future feature beans inside these containers must use
 * {@code @ConditionalOnMissingBean} so applications can override framework
 * defaults.</p>
 */
@AutoConfiguration(after = SudarshanAutoConfiguration.class)
public class SudarshanOptionalFeatureAutoConfiguration {

	private static final Log logger = LogFactory.getLog(SudarshanOptionalFeatureAutoConfiguration.class);

	/**
	 * Container for the central authorization coordinator. Active whenever
	 * authorization is enabled, even with no contributors, so requests deny by
	 * default instead of bypassing coordination.
	 */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator")
	static class AuthorizationConfiguration {

		@Bean
		@ConditionalOnMissingBean(AuthorizationCoordinator.class)
		AuthorizationCoordinator authorizationCoordinator(ObjectProvider<AuthorizationContributor> contributors) {
			return new DefaultAuthorizationCoordinator(contributors.orderedStream().toList());
		}

	}

	/** Container for RBAC beans from {@code security-authorization}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.rbac", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.authorization.AuthorizationModule")
	static class RbacConfiguration {

		@Bean
		@ConditionalOnMissingBean(RoleMappingRegistry.class)
		RoleMappingRegistry roleMappingRegistry() {
			return new DefaultRoleMappingRegistry();
		}

		@Bean
		@ConditionalOnMissingBean(RbacAuthorizationContributor.class)
		RbacAuthorizationContributor rbacAuthorizationContributor(RoleMappingRegistry roleMappingRegistry,
				ObjectProvider<RoleGrantSource> roleGrantSources,
				ObjectProvider<PermissionGrantSource> permissionGrantSources) {
			return new RbacAuthorizationContributor(roleMappingRegistry,
					roleGrantSources.orderedStream().toList(),
					permissionGrantSources.orderedStream().toList());
		}

		@Bean
		@ConditionalOnMissingBean(RoleAuthorizationGuard.class)
		RoleAuthorizationGuard roleAuthorizationGuard(AuthorizationCoordinator authorizationCoordinator) {
			return new RoleAuthorizationGuard(authorizationCoordinator);
		}

		@Bean
		@ConditionalOnMissingBean(KeycloakRoleGrantExtractor.class)
		KeycloakRoleGrantExtractor keycloakRoleGrantExtractor(KeycloakProperties keycloak) {
			return new KeycloakRoleGrantExtractor(SudarshanJwtAutoConfiguration.configuredClientIds(keycloak));
		}

		@Bean
		@ConditionalOnMissingBean(RbacEndpointAuthorizationCustomizer.class)
		RbacEndpointAuthorizationCustomizer rbacEndpointAuthorizationCustomizer(
				AuthorizationCoordinator authorizationCoordinator,
				KeycloakRoleGrantExtractor keycloakRoleGrantExtractor,
				ObjectProvider<EndpointRoleRule> endpointRoleRules) {
			return new RbacEndpointAuthorizationCustomizer(authorizationCoordinator, keycloakRoleGrantExtractor,
					endpointRoleRules.orderedStream().toList());
		}

	}

	/** Container for group-authorization beans from {@code security-authorization}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.groups", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.authorization.AuthorizationModule")
	static class GroupsConfiguration {

		@Bean
		@ConditionalOnMissingBean(GroupMappingRegistry.class)
		GroupMappingRegistry groupMappingRegistry() {
			return new DefaultGroupMappingRegistry();
		}

		@Bean
		@ConditionalOnMissingBean(GroupAuthorizationContributor.class)
		GroupAuthorizationContributor groupAuthorizationContributor(GroupMappingRegistry groupMappingRegistry,
				ObjectProvider<GroupMembershipSource> membershipSources) {
			return new GroupAuthorizationContributor(groupMappingRegistry,
					membershipSources.orderedStream().toList());
		}

		@Bean
		@ConditionalOnMissingBean(GroupAuthorizationGuard.class)
		GroupAuthorizationGuard groupAuthorizationGuard(AuthorizationCoordinator authorizationCoordinator) {
			return new GroupAuthorizationGuard(authorizationCoordinator);
		}

		@Bean
		@ConditionalOnMissingBean(GroupRoleGrantSource.class)
		GroupRoleGrantSource groupRoleGrantSource(GroupMappingRegistry groupMappingRegistry,
				ObjectProvider<GroupMembershipSource> membershipSources) {
			return new GroupRoleGrantSource(groupMappingRegistry, membershipSources.orderedStream().toList());
		}

		@Bean
		@ConditionalOnMissingBean(GroupPermissionGrantSource.class)
		GroupPermissionGrantSource groupPermissionGrantSource(GroupMappingRegistry groupMappingRegistry,
				ObjectProvider<GroupMembershipSource> membershipSources) {
			return new GroupPermissionGrantSource(groupMappingRegistry,
					membershipSources.orderedStream().toList());
		}

		@Bean
		@ConditionalOnMissingBean(GroupEndpointAuthorizationCustomizer.class)
		GroupEndpointAuthorizationCustomizer groupEndpointAuthorizationCustomizer(
				AuthorizationCoordinator authorizationCoordinator, ObjectProvider<EndpointGroupRule> endpointGroupRules) {
			return new GroupEndpointAuthorizationCustomizer(authorizationCoordinator,
					endpointGroupRules.orderedStream().toList());
		}

	}

	/** Container for permission-management beans from {@code security-authorization}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.permissions", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.authorization.AuthorizationModule")
	static class PermissionsConfiguration {

		@Bean
		@ConditionalOnMissingBean(PermissionRegistry.class)
		PermissionRegistry permissionRegistry() {
			return new DefaultPermissionRegistry();
		}

		@Bean
		@ConditionalOnMissingBean(PermissionAuthorizationContributor.class)
		PermissionAuthorizationContributor permissionAuthorizationContributor(PermissionRegistry permissionRegistry,
				ObjectProvider<RoleMappingRegistry> roleMappingRegistries,
				ObjectProvider<RoleGrantSource> roleGrantSources,
				ObjectProvider<RolePermissionGrantSource> rolePermissionGrantSources,
				ObjectProvider<GroupMappingRegistry> groupMappingRegistries,
				ObjectProvider<GroupMembershipSource> groupMembershipSources,
				ObjectProvider<GroupPermissionGrantSource> groupPermissionGrantSources,
				ObjectProvider<PermissionGrantSource> permissionGrantSources) {
			List<PermissionGrantSource> sources = new ArrayList<>(
					permissionGrantSources.orderedStream().toList());
			RoleMappingRegistry roleMappingRegistry = roleMappingRegistries.getIfAvailable();
			if (roleMappingRegistry != null && rolePermissionGrantSources.getIfAvailable() == null) {
				sources.add(new RolePermissionGrantSource(roleMappingRegistry,
						roleGrantSources.orderedStream().toList()));
			}
			GroupMappingRegistry groupMappingRegistry = groupMappingRegistries.getIfAvailable();
			if (groupMappingRegistry != null && groupPermissionGrantSources.getIfAvailable() == null) {
				sources.add(new GroupPermissionGrantSource(groupMappingRegistry,
						groupMembershipSources.orderedStream().toList()));
			}
			return new PermissionAuthorizationContributor(permissionRegistry, sources);
		}

		@Bean
		@ConditionalOnMissingBean(PermissionAuthorizationGuard.class)
		PermissionAuthorizationGuard permissionAuthorizationGuard(AuthorizationCoordinator authorizationCoordinator) {
			return new PermissionAuthorizationGuard(authorizationCoordinator);
		}

	}

	/** Container for annotation-support beans from {@code security-authorization}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.annotations", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.authorization.AuthorizationModule")
	@EnableMethodSecurity(prePostEnabled = false, securedEnabled = false, jsr250Enabled = false,
			proxyTargetClass = true)
	static class AnnotationsConfiguration {

		@Bean
		@ConditionalOnMissingBean(MethodPrincipalResolver.class)
		MethodPrincipalResolver methodPrincipalResolver() {
			return authentication -> {
				if (authentication == null || !authentication.isAuthenticated()
						|| authentication instanceof AnonymousAuthenticationToken) {
					return Optional.empty();
				}
				if (authentication instanceof SudarshanJwtAuthenticationToken token) {
					return Optional.of(token.authenticationContext());
				}
				return Optional.empty();
			};
		}

		@Bean
		@ConditionalOnMissingBean(MethodAuthorizationRequestResolver.class)
		MethodAuthorizationRequestResolver methodAuthorizationRequestResolver() {
			return new DefaultMethodAuthorizationRequestResolver();
		}

		@Bean
		@ConditionalOnMissingBean(MethodAuthorizationEvaluator.class)
		MethodAuthorizationEvaluator methodAuthorizationEvaluator(AuthorizationCoordinator authorizationCoordinator,
				MethodAuthorizationRequestResolver methodAuthorizationRequestResolver) {
			return new DefaultMethodAuthorizationEvaluator(authorizationCoordinator,
					methodAuthorizationRequestResolver);
		}

		@Bean
		@ConditionalOnMissingBean(OwnershipAuthorizationContributor.class)
		OwnershipAuthorizationContributor ownershipAuthorizationContributor(
				ObjectProvider<OwnershipResolver> ownershipResolvers) {
			OwnershipResolver resolver = ownershipResolvers.getIfAvailable();
			return (resolver != null) ? new OwnershipAuthorizationContributor(resolver)
					: new OwnershipAuthorizationContributor();
		}

		@Bean
		@ConditionalOnMissingBean(AnnotationAuthorizationManager.class)
		AnnotationAuthorizationManager annotationAuthorizationManager(MethodPrincipalResolver methodPrincipalResolver,
				MethodAuthorizationEvaluator methodAuthorizationEvaluator) {
			return new AnnotationAuthorizationManager(methodPrincipalResolver, methodAuthorizationEvaluator);
		}

		@Bean
		@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
		@ConditionalOnMissingBean(name = "authorizationAnnotationMethodInterceptor")
		AuthorizationManagerBeforeMethodInterceptor authorizationAnnotationMethodInterceptor(
				AnnotationAuthorizationManager annotationAuthorizationManager) {
			AuthorizationManagerBeforeMethodInterceptor interceptor = new AuthorizationManagerBeforeMethodInterceptor(
					annotationPointcut(), annotationAuthorizationManager);
			interceptor.setOrder(AuthorizationInterceptorsOrder.PRE_AUTHORIZE.getOrder());
			return interceptor;
		}

		private static Pointcut annotationPointcut() {
			ComposablePointcut pointcut = new ComposablePointcut(
					new AnnotationMatchingPointcut(RequirePermission.class, true));
			pointcut.union(new AnnotationMatchingPointcut(null, RequirePermission.class, true));
			pointcut.union(new AnnotationMatchingPointcut(RequireGroup.class, true));
			pointcut.union(new AnnotationMatchingPointcut(null, RequireGroup.class, true));
			pointcut.union(new AnnotationMatchingPointcut(RequireAnyRole.class, true));
			pointcut.union(new AnnotationMatchingPointcut(null, RequireAnyRole.class, true));
			pointcut.union(new AnnotationMatchingPointcut(RequireOwnership.class, true));
			pointcut.union(new AnnotationMatchingPointcut(null, RequireOwnership.class, true));
			return pointcut;
		}

	}

	/** Container for ABAC beans from {@code security-abac}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.abac", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.abac.AbacModule")
	static class AbacConfiguration {

		@Bean
		@ConditionalOnMissingBean(AbacEnvironment.class)
		AbacEnvironment abacEnvironment() {
			return AbacEnvironment.empty();
		}

		@Bean
		@ConditionalOnMissingBean(AbacAttributeRegistry.class)
		AbacAttributeRegistry abacAttributeRegistry() {
			return new DefaultAbacAttributeRegistry();
		}

		@Bean
		@ConditionalOnMissingBean(AbacAttributeResolver.class)
		AbacAttributeResolver abacAttributeResolver(AbacAttributeRegistry registry,
				ObjectProvider<AttributeProvider> attributeProviders,
				ObjectProvider<OwnershipResolver> ownershipResolvers, ObjectProvider<Clock> clocks,
				AbacEnvironment environment) {
			Clock clock = clocks.getIfAvailable();
			return new DefaultAbacAttributeResolver(registry, attributeProviders.orderedStream().toList(),
					ownershipResolvers.getIfAvailable(), (clock != null) ? clock : Clock.systemUTC(),
					environment);
		}

		@Bean
		@ConditionalOnMissingBean(AbacAuthorizationContributor.class)
		AbacAuthorizationContributor abacAuthorizationContributor(AbacAttributeResolver resolver,
				ObjectProvider<AbacConditionEvaluator> evaluators) {
			return new AbacAuthorizationContributor(resolver, evaluators.orderedStream().toList());
		}

	}

	/** Container for Keycloak identity-management beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.identity-management", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class IdentityManagementConfiguration {

		@Bean
		@ConditionalOnMissingBean(IdentityManagementClient.class)
		IdentityManagementClient identityManagementClient(KeycloakAdminProperties admin,
				KeycloakProperties keycloak) {
			return new KeycloakIdentityManagementClient(admin.getBaseUrl(), keycloak.getServerUrl(),
					keycloak.getRealm(), admin.getClientId(), admin.getClientSecret());
		}

		@Bean
		@ConditionalOnMissingBean(AuditPublisher.class)
		AuditPublisher identityAdministrationAuditPublisher(ObjectProvider<AuditSink> auditSinks,
				AuditProperties auditProperties) {
			List<AuditSink> sinks = auditSinks.orderedStream().toList();
			return event -> {
				if (!sinks.isEmpty()) {
					for (AuditSink sink : sinks) {
						try {
							sink.write(event);
						}
						catch (RuntimeException failure) {
							throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE, failure);
						}
					}
					return;
				}
				if (auditProperties.isEnabled()) {
					throw new SudarshanException(SecurityErrorCode.AUDIT_FAILURE);
				}
				logger.info("Sudarshan security audit event " + event);
			};
		}

		@Bean
		@ConditionalOnMissingBean
		IdentityAdministrationExecutor identityAdministrationExecutor(IdentityManagementClient client,
				ObjectProvider<AuthorizationCoordinator> authorizationCoordinator,
				ObjectProvider<IdentityAdministrationPermissionResolver> permissionResolver,
				ObjectProvider<AuditPublisher> auditPublisher) {
			return new IdentityAdministrationExecutor(client, authorizationCoordinator.getIfAvailable(),
					permissionResolver.getIfAvailable(), auditPublisher.getIfAvailable());
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		IdentityUserAdminController identityUserAdminController(IdentityAdministrationExecutor executor) {
			return new IdentityUserAdminController(executor);
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		IdentityRoleAdminController identityRoleAdminController(IdentityAdministrationExecutor executor) {
			return new IdentityRoleAdminController(executor);
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		IdentityGroupAdminController identityGroupAdminController(IdentityAdministrationExecutor executor) {
			return new IdentityGroupAdminController(executor);
		}

	}

	/** Container for audit beans from {@code security-audit}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.audit", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.audit.AuditModule")
	static class AuditConfiguration {
	}

	/** Container for policy-management beans from {@code security-policy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.policy.PolicyModule")
	static class PolicyConfiguration {

		@Bean
		@ConditionalOnMissingBean(PolicyManager.class)
		@ConditionalOnBean(PolicyStorage.class)
		PolicyManager policyManager(PolicyStorage storage, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new PolicyManager(storage, (clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(PolicyEngine.class)
		@ConditionalOnBean(PolicyStorage.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider",
				havingValue = "internal", matchIfMissing = true)
		PolicyEngine policyEngine(PolicyStorage storage, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new DefaultPolicyEngine(storage, (clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(PolicyAuthorizationContributor.class)
		PolicyAuthorizationContributor policyAuthorizationContributor(
				ObjectProvider<PolicyEngine> policyEngines) {
			PolicyEngine engine = policyEngines.getIfAvailable();
			return (engine != null) ? new PolicyAuthorizationContributor(engine)
					: new PolicyAuthorizationContributor();
		}

	}

	/** Container for multi-tenancy beans from {@code security-multitenancy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.multitenancy", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.multitenancy.MultitenancyModule")
	static class MultitenancyConfiguration {
	}

	/** Container for Micrometer metrics integration beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.metrics", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
	static class MetricsConfiguration {
	}

	/** Container for Micrometer tracing integration beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.tracing", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.tracing.Tracer")
	static class TracingConfiguration {
	}

	/** Container for MFA integration beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.mfa", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class MfaConfiguration {
	}

	/** Container for SSO integration beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authentication.sso", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class SsoConfiguration {
	}

	/** Container for identity-federation beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authentication.federation", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class FederationConfiguration {
	}

	/** Container for OPA adapter beans from {@code security-policy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.integrations.opa", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.policy.PolicyModule")
	static class OpaIntegrationConfiguration {
	}

	/** Container for Redis-backed adapter beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.integrations.redis", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "org.springframework.data.redis.connection.RedisConnectionFactory")
	static class RedisIntegrationConfiguration {
	}

}
