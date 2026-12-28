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
import com.shvmpk.sudarshan.authentication.web.PostAuthenticationFilter;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.autoconfigure.authorization.GroupEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.authorization.KeycloakRoleGrantExtractor;
import com.shvmpk.sudarshan.autoconfigure.authorization.RbacEndpointAuthorizationCustomizer;
import com.shvmpk.sudarshan.autoconfigure.config.ApiProperties;
import com.shvmpk.sudarshan.autoconfigure.config.AuditProperties;
import com.shvmpk.sudarshan.autoconfigure.config.CorsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakAdminProperties;
import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.autoconfigure.config.MultitenancyProperties;
import com.shvmpk.sudarshan.autoconfigure.identity.MfaEnforcementFilter;
import com.shvmpk.sudarshan.keycloak.federation.IdentityProviderRegistry;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyEvaluator;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyRule;
import com.shvmpk.sudarshan.keycloak.session.SessionPolicyConfig;
import com.shvmpk.sudarshan.keycloak.sso.KeycloakSsoService;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantResolutionFilter;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.web.TenantAdminController;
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
import com.shvmpk.sudarshan.audit.AuditExportService;
import com.shvmpk.sudarshan.audit.AuditRetentionService;
import com.shvmpk.sudarshan.audit.AuditStore;
import com.shvmpk.sudarshan.audit.InMemoryAuditStore;
import com.shvmpk.sudarshan.audit.ReliableAuditPublisher;
import com.shvmpk.sudarshan.audit.StructuredAuditLogger;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.audit.web.AuditAdminController;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;
import com.shvmpk.sudarshan.core.observability.SecurityTracer;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.authorization.PlatformAdministrationAuthorizer;
import com.shvmpk.sudarshan.core.cache.CacheAdapter;
import com.shvmpk.sudarshan.core.cache.CacheInvalidationPublisher;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.policy.PolicyEngine;
import com.shvmpk.sudarshan.core.policy.PolicyStorage;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationStrategy;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.multitenancy.TenantConsistencyAuthorizationContributor;
import com.shvmpk.sudarshan.multitenancy.TenantContextHolder;
import com.shvmpk.sudarshan.multitenancy.isolation.DatabasePerTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.SchemaPerTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.SharedSchemaTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantDataSourceRegistry;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;
import com.shvmpk.sudarshan.multitenancy.persistence.InMemoryTenantRepository;
import com.shvmpk.sudarshan.multitenancy.persistence.TenantRepository;
import com.shvmpk.sudarshan.multitenancy.resolution.DefaultTenantMembershipValidator;
import com.shvmpk.sudarshan.multitenancy.resolution.HeaderTenantResolver;
import com.shvmpk.sudarshan.multitenancy.resolution.SubdomainTenantResolver;
import com.shvmpk.sudarshan.multitenancy.resolution.TenantMembershipValidator;
import com.shvmpk.sudarshan.multitenancy.resolution.TenantResolutionChain;
import com.shvmpk.sudarshan.multitenancy.resolution.TokenClaimTenantResolver;
import com.shvmpk.sudarshan.autoconfigure.config.OpaIntegrationProperties;
import com.shvmpk.sudarshan.autoconfigure.policy.PolicyAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.policy.web.PolicyAdminController;
import com.shvmpk.sudarshan.keycloak.authorization.KeycloakAuthorizationPolicyEngine;
import com.shvmpk.sudarshan.keycloak.authorization.KeycloakAuthorizationServicesClient;
import com.shvmpk.sudarshan.keycloak.authorization.SubjectAccessTokenProvider;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakIdentityManagementClient;
import com.shvmpk.sudarshan.policy.DefaultPolicyEngine;
import com.shvmpk.sudarshan.policy.PolicyAuthorizationContributor;
import com.shvmpk.sudarshan.policy.PolicyManager;
import com.shvmpk.sudarshan.policy.PolicyMutationListener;
import com.shvmpk.sudarshan.policy.PolicySimulationService;
import com.shvmpk.sudarshan.policy.cache.CachingPolicyEngine;
import com.shvmpk.sudarshan.policy.cache.LocalBoundedCacheAdapter;
import com.shvmpk.sudarshan.policy.cache.RedisCacheInvalidationBus;
import com.shvmpk.sudarshan.policy.cache.RedisOutageMode;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyClient;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyEngine;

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
 * <p>
 * Runs after {@link SudarshanAutoConfiguration} so configuration-properties registration
 * and startup validation are established first. Every nested configuration is isolated
 * behind both an enabling property condition and a class-name condition, so disabled
 * features and absent optional modules register no beans. Future feature beans inside
 * these containers must use {@code @ConditionalOnMissingBean} so applications can
 * override framework defaults.
 * </p>
 */
@AutoConfiguration(after = { SudarshanAutoConfiguration.class, SudarshanPolicyPersistenceAutoConfiguration.class,
		SudarshanMultitenancyPersistenceAutoConfiguration.class, SudarshanAuditPersistenceAutoConfiguration.class,
		SudarshanRedisAutoConfiguration.class })
public class SudarshanOptionalFeatureAutoConfiguration {

	private static final Log logger = LogFactory.getLog(SudarshanOptionalFeatureAutoConfiguration.class);

	/**
	 * Container for the central authorization coordinator. Active whenever authorization
	 * is enabled, even with no contributors, so requests deny by default instead of
	 * bypassing coordination.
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
			return new RbacAuthorizationContributor(roleMappingRegistry, roleGrantSources.orderedStream().toList(),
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
				ObjectProvider<EndpointRoleRule> endpointRoleRules,
				ObjectProvider<TenantContextAccessor> tenantContextAccessors) {
			return new RbacEndpointAuthorizationCustomizer(authorizationCoordinator, keycloakRoleGrantExtractor,
					endpointRoleRules.orderedStream().toList(), tenantContextAccessors.getIfAvailable());
		}

	}

	/** Container for group-authorization beans from {@code security-authorization}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authorization.groups", name = "enabled", havingValue = "true")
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
			return new GroupAuthorizationContributor(groupMappingRegistry, membershipSources.orderedStream().toList());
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
			return new GroupPermissionGrantSource(groupMappingRegistry, membershipSources.orderedStream().toList());
		}

		@Bean
		@ConditionalOnMissingBean(GroupEndpointAuthorizationCustomizer.class)
		GroupEndpointAuthorizationCustomizer groupEndpointAuthorizationCustomizer(
				AuthorizationCoordinator authorizationCoordinator, ObjectProvider<EndpointGroupRule> endpointGroupRules,
				ObjectProvider<TenantContextAccessor> tenantContextAccessors) {
			return new GroupEndpointAuthorizationCustomizer(authorizationCoordinator,
					endpointGroupRules.orderedStream().toList(), tenantContextAccessors.getIfAvailable());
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
			List<PermissionGrantSource> sources = new ArrayList<>(permissionGrantSources.orderedStream().toList());
			RoleMappingRegistry roleMappingRegistry = roleMappingRegistries.getIfAvailable();
			if (roleMappingRegistry != null && rolePermissionGrantSources.getIfAvailable() == null) {
				sources
					.add(new RolePermissionGrantSource(roleMappingRegistry, roleGrantSources.orderedStream().toList()));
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
		MethodAuthorizationRequestResolver methodAuthorizationRequestResolver(
				ObjectProvider<TenantContextAccessor> tenantContextAccessors) {
			DefaultMethodAuthorizationRequestResolver delegate = new DefaultMethodAuthorizationRequestResolver();
			return (principal, invocation) -> {
				com.shvmpk.sudarshan.core.authorization.AuthorizationRequest base = delegate.resolve(principal,
						invocation);
				TenantContextAccessor accessor = tenantContextAccessors.getIfAvailable();
				if (accessor == null || base.tenant().isPresent()) {
					return base;
				}
				Optional<com.shvmpk.sudarshan.core.context.TenantContext> activeTenant = accessor.current();
				if (activeTenant.isEmpty()) {
					return base;
				}
				com.shvmpk.sudarshan.core.authorization.AuthorizationRequest.Builder builder = com.shvmpk.sudarshan.core.authorization.AuthorizationRequest
					.builder(base.principal(), base.resource(), base.action())
					.requiredPermissions(base.requiredPermissions())
					.attributes(base.attributes())
					.tenant(activeTenant.get());
				base.applicationId().ifPresent(builder::applicationId);
				base.correlationId().ifPresent(builder::correlationId);
				return builder.build();
			};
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
					ownershipResolvers.getIfAvailable(), (clock != null) ? clock : Clock.systemUTC(), environment);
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
		IdentityManagementClient identityManagementClient(KeycloakAdminProperties admin, KeycloakProperties keycloak) {
			return new KeycloakIdentityManagementClient(admin.getBaseUrl(), keycloak.getServerUrl(),
					keycloak.getRealm(), admin.getClientId(), admin.getClientSecret());
		}

		@Bean
		@ConditionalOnProperty(prefix = "enterprise.security.audit", name = "enabled", havingValue = "false",
				matchIfMissing = true)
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

		@Bean
		@ConditionalOnMissingBean(name = "structuredAuditLogger")
		AuditSink structuredAuditLogger() {
			return new StructuredAuditLogger();
		}

		@Bean
		@ConditionalOnMissingBean(AuditStore.class)
		AuditStore inMemoryAuditStore() {
			return new InMemoryAuditStore();
		}

		@Bean(destroyMethod = "close")
		@ConditionalOnMissingBean(AuditPublisher.class)
		AuditPublisher reliableAuditPublisher(ObjectProvider<AuditSink> auditSinks, AuditProperties auditProperties,
				ObjectProvider<SecurityMetrics> metricsProvider) {
			return new ReliableAuditPublisher(auditSinks.orderedStream().toList(), auditProperties.isAsync(),
					ReliableAuditPublisher.DEFAULT_QUEUE_CAPACITY, ReliableAuditPublisher.DEFAULT_MAX_RETRIES,
					metricsProvider.getIfAvailable());
		}

		@Bean
		@ConditionalOnMissingBean(AuditExportService.class)
		AuditExportService auditExportService(AuditStore auditStore) {
			return new AuditExportService(auditStore);
		}

		@Bean
		@ConditionalOnMissingBean(AuditRetentionService.class)
		AuditRetentionService auditRetentionService(AuditStore auditStore, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new AuditRetentionService(auditStore, java.time.Duration.ofDays(90),
					(clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(AuditAdministrationExecutor.class)
		AuditAdministrationExecutor auditAdministrationExecutor(AuditStore auditStore, AuditExportService exportService,
				AuditRetentionService retentionService,
				ObjectProvider<AuthorizationCoordinator> authorizationCoordinator,
				ObjectProvider<AuditAdministrationPermissionResolver> permissionResolver, AuditPublisher auditPublisher,
				ObjectProvider<TenantContextAccessor> tenantContextAccessor,
				ObjectProvider<PlatformAdministrationAuthorizer> platformAuthorizer) {
			return new AuditAdministrationExecutor(auditStore, exportService, retentionService,
					authorizationCoordinator.getIfAvailable(), permissionResolver.getIfAvailable(), auditPublisher,
					tenantContextAccessor.getIfAvailable(), platformAuthorizer.getIfAvailable());
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		AuditAdminController auditAdminController(AuditAdministrationExecutor executor) {
			return new AuditAdminController(executor);
		}

	}

	/** Container for policy-management beans from {@code security-policy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.policy.PolicyModule")
	static class PolicyConfiguration {

		@Bean
		@ConditionalOnMissingBean(PolicyManager.class)
		@ConditionalOnBean(PolicyStorage.class)
		PolicyManager policyManager(PolicyStorage storage, ObjectProvider<Clock> clocks,
				ObjectProvider<PolicyMutationListener> mutationListeners, ObjectProvider<PolicyEngine> policyEngines) {
			Clock clock = clocks.getIfAvailable();
			List<PolicyMutationListener> listeners = new ArrayList<>(mutationListeners.orderedStream().toList());
			listeners.add(event -> {
				PolicyEngine engine = policyEngines.getIfAvailable();
				if (engine instanceof PolicyMutationListener listener) {
					listener.onMutation(event);
				}
			});
			return new PolicyManager(storage, (clock != null) ? clock : Clock.systemUTC(), listeners);
		}

		@Bean
		@ConditionalOnMissingBean(PolicyEngine.class)
		@ConditionalOnBean(PolicyStorage.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider", havingValue = "internal",
				matchIfMissing = true)
		PolicyEngine policyEngine(PolicyStorage storage, ObjectProvider<Clock> clocks,
				ObjectProvider<CacheAdapter> cacheAdapters,
				ObjectProvider<CacheInvalidationPublisher> invalidationPublishers,
				ObjectProvider<RedisCacheInvalidationBus> redisInvalidationBuses) {
			Clock effectiveClock = (clocks.getIfAvailable() != null) ? clocks.getIfAvailable() : Clock.systemUTC();
			PolicyEngine delegate = new DefaultPolicyEngine(storage, effectiveClock);
			CacheAdapter cache = cacheAdapters.getIfAvailable();
			if (cache == null) {
				cache = new LocalBoundedCacheAdapter(LocalBoundedCacheAdapter.DEFAULT_MAX_ENTRIES, effectiveClock);
			}
			CacheInvalidationPublisher publisher = invalidationPublishers.getIfAvailable();
			CachingPolicyEngine cachingEngine = new CachingPolicyEngine(delegate, cache,
					CachingPolicyEngine.DEFAULT_TTL, RedisOutageMode.FALLBACK_DELEGATE,
					(publisher != null) ? publisher : message -> {
					}, effectiveClock, java.util.UUID.randomUUID().toString());
			RedisCacheInvalidationBus bus = redisInvalidationBuses.getIfAvailable();
			if (bus != null) {
				bus.registerListener(cachingEngine);
			}
			return cachingEngine;
		}

		@Bean
		@ConditionalOnMissingBean(PolicyEngine.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider", havingValue = "opa")
		@ConditionalOnBean(OpaPolicyClient.class)
		PolicyEngine opaPolicyEngine(OpaPolicyClient opaPolicyClient, ObjectProvider<CacheAdapter> cacheAdapters,
				ObjectProvider<CacheInvalidationPublisher> invalidationPublishers,
				ObjectProvider<RedisCacheInvalidationBus> redisInvalidationBuses, ObjectProvider<Clock> clocks) {
			Clock effectiveClock = (clocks.getIfAvailable() != null) ? clocks.getIfAvailable() : Clock.systemUTC();
			PolicyEngine delegate = new OpaPolicyEngine(opaPolicyClient);
			CacheAdapter cache = cacheAdapters.getIfAvailable();
			if (cache == null) {
				return delegate;
			}
			CacheInvalidationPublisher publisher = invalidationPublishers.getIfAvailable();
			CachingPolicyEngine cachingEngine = new CachingPolicyEngine(delegate, cache,
					CachingPolicyEngine.DEFAULT_TTL, RedisOutageMode.FAIL_CLOSED,
					(publisher != null) ? publisher : message -> {
					}, effectiveClock, java.util.UUID.randomUUID().toString());
			RedisCacheInvalidationBus bus = redisInvalidationBuses.getIfAvailable();
			if (bus != null) {
				bus.registerListener(cachingEngine);
			}
			return cachingEngine;
		}

		@Bean
		@ConditionalOnMissingBean(KeycloakAuthorizationServicesClient.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider", havingValue = "keycloak")
		KeycloakAuthorizationServicesClient keycloakAuthorizationServicesClient(KeycloakProperties keycloak) {
			return new KeycloakAuthorizationServicesClient(keycloak.getServerUrl(), keycloak.getRealm(),
					keycloak.getClientId());
		}

		@Bean
		@ConditionalOnMissingBean(SubjectAccessTokenProvider.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider", havingValue = "keycloak")
		SubjectAccessTokenProvider subjectAccessTokenProvider() {
			return () -> {
				Authentication authentication = org.springframework.security.core.context.SecurityContextHolder
					.getContext()
					.getAuthentication();
				if (authentication instanceof SudarshanJwtAuthenticationToken token) {
					return Optional.ofNullable(token.getToken().getTokenValue());
				}
				return Optional.empty();
			};
		}

		@Bean
		@ConditionalOnMissingBean(PolicyEngine.class)
		@ConditionalOnProperty(prefix = "enterprise.security.policy", name = "provider", havingValue = "keycloak")
		@ConditionalOnBean({ KeycloakAuthorizationServicesClient.class, SubjectAccessTokenProvider.class })
		PolicyEngine keycloakPolicyEngine(KeycloakAuthorizationServicesClient client,
				SubjectAccessTokenProvider tokenProvider) {
			return new KeycloakAuthorizationPolicyEngine(client, tokenProvider);
		}

		@Bean
		@ConditionalOnMissingBean(PolicySimulationService.class)
		@ConditionalOnBean(PolicyEngine.class)
		PolicySimulationService policySimulationService(PolicyEngine policyEngine, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new PolicySimulationService(policyEngine, (clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(PolicyAuthorizationContributor.class)
		PolicyAuthorizationContributor policyAuthorizationContributor(ObjectProvider<PolicyEngine> policyEngines,
				ObjectProvider<AuditPublisher> auditPublishers, ObjectProvider<SecurityMetrics> metricsProvider,
				ObjectProvider<SecurityTracer> tracerProvider,
				com.shvmpk.sudarshan.autoconfigure.config.PolicyProperties policyProperties) {
			PolicyEngine engine = policyEngines.getIfAvailable();
			if (engine == null) {
				return new PolicyAuthorizationContributor();
			}
			String providerLabel = (policyProperties.getProvider() != null)
					? policyProperties.getProvider().name().toLowerCase(java.util.Locale.ROOT) : "unknown";
			PolicyEngine instrumented = request -> {
				SecurityMetrics metrics = metricsProvider.getIfAvailable();
				SecurityTracer tracer = tracerProvider.getIfAvailable();
				long startNanos = System.nanoTime();
				java.util.function.Supplier<com.shvmpk.sudarshan.core.authorization.AuthorizationDecision> eval = () -> engine
					.evaluate(request);
				com.shvmpk.sudarshan.core.authorization.AuthorizationDecision decision = (tracer != null)
						? tracer.trace("sudarshan.policy.evaluate",
								java.util.Map.of("provider", providerLabel, "action", request.action().name()), eval)
						: eval.get();
				if (metrics != null && decision != null) {
					java.time.Duration elapsed = java.time.Duration
						.ofNanos(Math.max(0L, System.nanoTime() - startNanos));
					metrics.recordPolicyEvaluation(providerLabel,
							decision.outcome().name().toLowerCase(java.util.Locale.ROOT), elapsed);
					if (decision.isDenied()) {
						metrics.recordAuthorizationDenied("policy_denied");
					}
				}
				return decision;
			};
			AuditPublisher publisher = auditPublishers.getIfAvailable();
			return new PolicyAuthorizationContributor(instrumented, publisher);
		}

		@Bean
		@ConditionalOnMissingBean(PolicyAdministrationExecutor.class)
		@ConditionalOnBean({ PolicyManager.class, PolicySimulationService.class })
		PolicyAdministrationExecutor policyAdministrationExecutor(PolicyManager policyManager,
				PolicySimulationService simulationService,
				ObjectProvider<AuthorizationCoordinator> authorizationCoordinator,
				ObjectProvider<PolicyAdministrationPermissionResolver> permissionResolver,
				ObjectProvider<AuditPublisher> auditPublisher,
				ObjectProvider<TenantContextAccessor> tenantContextAccessor) {
			TenantContextAccessor accessor = tenantContextAccessor.getIfAvailable();
			return new PolicyAdministrationExecutor(policyManager, simulationService,
					authorizationCoordinator.getIfAvailable(), permissionResolver.getIfAvailable(),
					auditPublisher.getIfAvailable(), (accessor != null) ? accessor::current : Optional::empty);
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnBean(PolicyAdministrationExecutor.class)
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		PolicyAdminController policyAdminController(PolicyAdministrationExecutor executor) {
			return new PolicyAdminController(executor);
		}

	}

	/** Container for multi-tenancy beans from {@code security-multitenancy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.multitenancy", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.multitenancy.MultitenancyModule")
	static class MultitenancyConfiguration {

		@Bean
		@ConditionalOnMissingBean(TenantContextAccessor.class)
		TenantContextAccessor tenantContextAccessor() {
			return TenantContextHolder.ACCESSOR;
		}

		@Bean
		@ConditionalOnMissingBean(TenantMembershipValidator.class)
		TenantMembershipValidator tenantMembershipValidator(MultitenancyProperties properties) {
			if (properties.getStrategy() == MultitenancyProperties.Strategy.TOKEN_CLAIMS
					&& properties.getClaimName() != null && !properties.getClaimName().isBlank()) {
				return new DefaultTenantMembershipValidator(List.of(properties.getClaimName()));
			}
			return new DefaultTenantMembershipValidator();
		}

		@Bean
		@ConditionalOnMissingBean(TenantResolver.class)
		TenantResolver tenantResolver(MultitenancyProperties properties,
				TenantMembershipValidator membershipValidator) {
			return switch (properties.getStrategy()) {
				case TOKEN_CLAIMS -> new TokenClaimTenantResolver(properties.getClaimName());
				case HEADER -> new HeaderTenantResolver(properties.getHeaderName(), membershipValidator);
				case SUBDOMAIN -> new SubdomainTenantResolver(properties.getBaseDomain(), membershipValidator);
				case CUSTOM -> throw new IllegalStateException(
						"enterprise.security.multitenancy.strategy=custom requires a TenantResolver bean");
			};
		}

		@Bean
		@ConditionalOnMissingBean(TenantResolutionChain.class)
		TenantResolutionChain tenantResolutionChain(ObjectProvider<TenantResolver> resolvers,
				TenantMembershipValidator membershipValidator) {
			return new TenantResolutionChain(resolvers.orderedStream().toList(), membershipValidator);
		}

		@Bean
		@ConditionalOnMissingBean(TenantDataSourceRegistry.class)
		TenantDataSourceRegistry tenantDataSourceRegistry() {
			return new TenantDataSourceRegistry();
		}

		@Bean
		@ConditionalOnMissingBean(TenantIsolationStrategy.class)
		TenantIsolationStrategy tenantIsolationStrategy(MultitenancyProperties properties,
				TenantDataSourceRegistry dataSourceRegistry) {
			TenantIsolationMode mode = (properties.getIsolation() != null) ? properties.getIsolation()
					: TenantIsolationMode.SHARED_SCHEMA;
			return switch (mode) {
				case SHARED_SCHEMA -> new SharedSchemaTenantIsolationStrategy();
				case SCHEMA_PER_TENANT -> new SchemaPerTenantIsolationStrategy();
				case DATABASE_PER_TENANT -> new DatabasePerTenantIsolationStrategy(dataSourceRegistry);
			};
		}

		@Bean
		@ConditionalOnMissingBean(TenantRepository.class)
		TenantRepository inMemoryTenantRepository() {
			return new InMemoryTenantRepository();
		}

		@Bean
		@ConditionalOnMissingBean(TenantLifecycleService.class)
		TenantLifecycleService tenantLifecycleService(TenantRepository tenantRepository,
				TenantIsolationStrategy isolationStrategy, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new TenantLifecycleService(tenantRepository, isolationStrategy,
					(clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(TenantConsistencyAuthorizationContributor.class)
		@ConditionalOnBean(AuthorizationCoordinator.class)
		TenantConsistencyAuthorizationContributor tenantConsistencyAuthorizationContributor(
				TenantContextAccessor tenantContextAccessor, TenantMembershipValidator membershipValidator) {
			return new TenantConsistencyAuthorizationContributor(tenantContextAccessor, membershipValidator);
		}

		@Bean
		@ConditionalOnMissingBean(name = "tenantResolutionPostAuthenticationFilter")
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		@ConditionalOnBean(ErrorResponseWriter.class)
		PostAuthenticationFilter tenantResolutionPostAuthenticationFilter(TenantResolutionChain resolutionChain,
				ErrorResponseWriter errorResponseWriter, TenantLifecycleService lifecycleService, ApiProperties api) {
			return new PostAuthenticationFilter(new TenantResolutionFilter(resolutionChain, errorResponseWriter,
					lifecycleService, api.getPublicPaths()), 0);
		}

		@Bean
		@ConditionalOnMissingBean(TenantAdministrationExecutor.class)
		TenantAdministrationExecutor tenantAdministrationExecutor(TenantLifecycleService lifecycleService,
				ObjectProvider<AuthorizationCoordinator> authorizationCoordinator,
				ObjectProvider<TenantAdministrationPermissionResolver> permissionResolver,
				ObjectProvider<AuditPublisher> auditPublisher, TenantContextAccessor tenantContextAccessor,
				ObjectProvider<PlatformAdministrationAuthorizer> platformAuthorizer) {
			return new TenantAdministrationExecutor(lifecycleService, authorizationCoordinator.getIfAvailable(),
					permissionResolver.getIfAvailable(), auditPublisher.getIfAvailable(), tenantContextAccessor,
					platformAuthorizer.getIfAvailable());
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		TenantAdminController tenantAdminController(TenantAdministrationExecutor executor) {
			return new TenantAdminController(executor);
		}

	}

	/** Container for Micrometer metrics integration beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.metrics", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
	static class MetricsConfiguration {

	}

	/** Container for Micrometer tracing integration beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.tracing", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.tracing.Tracer")
	static class TracingConfiguration {

	}

	/** Container for MFA integration beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.mfa", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class MfaConfiguration {

		@Bean
		@ConditionalOnMissingBean(MfaPolicyEvaluator.class)
		MfaPolicyEvaluator mfaPolicyEvaluator(ObjectProvider<MfaPolicyRule> rules, ObjectProvider<Clock> clocks) {
			Clock clock = clocks.getIfAvailable();
			return new MfaPolicyEvaluator(rules.orderedStream().toList(), (clock != null) ? clock : Clock.systemUTC());
		}

		@Bean
		@ConditionalOnMissingBean(name = "mfaEnforcementPostAuthenticationFilter")
		@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
		@ConditionalOnBean(ErrorResponseWriter.class)
		PostAuthenticationFilter mfaEnforcementPostAuthenticationFilter(MfaPolicyEvaluator evaluator,
				ErrorResponseWriter errorResponseWriter, ObjectProvider<TenantContextAccessor> tenantContextAccessors,
				ObjectProvider<AuditPublisher> auditPublishers, KeycloakProperties keycloakProperties) {
			return new PostAuthenticationFilter(new MfaEnforcementFilter(evaluator, errorResponseWriter,
					tenantContextAccessors.getIfAvailable(), auditPublishers.getIfAvailable(),
					Optional.ofNullable(keycloakProperties.getClientId()).filter(s -> !s.isBlank())), 10);
		}

	}

	/** Container for SSO integration beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authentication.sso", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class SsoConfiguration {

		@Bean
		@ConditionalOnMissingBean(SessionPolicyConfig.class)
		SessionPolicyConfig sessionPolicyConfig() {
			return SessionPolicyConfig.defaults();
		}

		@Bean
		@ConditionalOnMissingBean(KeycloakSsoService.class)
		KeycloakSsoService keycloakSsoService(KeycloakProperties keycloak, CorsProperties cors,
				ObjectProvider<IdentityProviderRegistry> idpRegistries) {
			return new KeycloakSsoService(keycloak.getServerUrl(), keycloak.getRealm(), keycloak.getClientId(),
					java.util.Set.copyOf(cors.getAllowedOrigins()), idpRegistries.getIfAvailable());
		}

	}

	/** Container for identity-federation beans from {@code security-keycloak}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.authentication.federation", name = "enabled",
			havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
	static class FederationConfiguration {

		@Bean
		@ConditionalOnMissingBean(IdentityProviderRegistry.class)
		IdentityProviderRegistry identityProviderRegistry() {
			return new IdentityProviderRegistry();
		}

	}

	/** Container for OPA adapter beans from {@code security-policy}. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.integrations.opa", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "com.shvmpk.sudarshan.policy.PolicyModule")
	static class OpaIntegrationConfiguration {

		@Bean
		@ConditionalOnMissingBean(OpaPolicyClient.class)
		OpaPolicyClient opaPolicyClient(OpaIntegrationProperties opaProperties) {
			return new OpaPolicyClient(opaProperties.getBaseUrl());
		}

	}

	/** Container for Redis-backed adapter beans. */
	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.integrations.redis", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "org.springframework.data.redis.connection.RedisConnectionFactory")
	static class RedisIntegrationConfiguration {

	}

}
