package com.shvmpk.sudarshan.example;

import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.jwt.JwtAttributeConverter;
import com.shvmpk.sudarshan.authorization.annotations.DefaultMethodAuthorizationRequestResolver;
import com.shvmpk.sudarshan.authorization.annotations.MethodAuthorizationRequestResolver;
import com.shvmpk.sudarshan.authorization.groups.Group;
import com.shvmpk.sudarshan.authorization.groups.GroupMappingRegistry;
import com.shvmpk.sudarshan.authorization.permissions.PermissionDefinition;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.Role;
import com.shvmpk.sudarshan.authorization.rbac.RoleMappingRegistry;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.PlatformAdministrationAuthorizer;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.policy.PolicyAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakAttributeConverter;
import com.shvmpk.sudarshan.keycloak.mfa.MfaPolicyRule;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/**
 * Sample application domain authorization mappings for {@code advanced} and
 * {@code enterprise} profiles.
 *
 * <p>
 * Demonstrates how consuming applications define their own roles, nested groups,
 * permissions, ownership rules, admin permission mappings, and MFA step-up rules using
 * Sudarshan SPIs — relying strictly on starter auto-configuration for HTTP filter chains,
 * web-security setup, and token validation.
 * </p>
 */
@Configuration(proxyBeanMethods = false)
@Profile({ "advanced", "enterprise" })
public class SampleDomainConfiguration {

	private static final String REPORT_EXPORT = "REPORT_EXPORT";

	private static final String IDENTITY_ADMIN = "IDENTITY_ADMIN";

	private static final String POLICY_ADMIN = "POLICY_ADMIN";

	private static final String TENANT_ADMIN = "TENANT_ADMIN";

	private static final String AUDIT_ADMIN = "AUDIT_ADMIN";

	@Bean
	SmartInitializingSingleton sampleDomainBootstrap(ObjectProvider<RoleMappingRegistry> roleRegistryProvider,
			ObjectProvider<GroupMappingRegistry> groupRegistryProvider,
			ObjectProvider<PermissionRegistry> permissionRegistryProvider) {
		return () -> {
			RoleMappingRegistry roleRegistry = roleRegistryProvider.getIfAvailable();
			if (roleRegistry != null) {
				roleRegistry.addHierarchy(Role.of("ADMIN"), Role.of("MANAGER"));
				roleRegistry.addHierarchy(Role.of("MANAGER"), Role.of("VIEWER"));
				roleRegistry.mapPermission(Role.of("MANAGER"), Permission.of(REPORT_EXPORT));
				roleRegistry.mapPermission(Role.of("ADMIN"), Permission.of(IDENTITY_ADMIN));
				roleRegistry.mapPermission(Role.of("ADMIN"), Permission.of(POLICY_ADMIN));
				roleRegistry.mapPermission(Role.of("ADMIN"), Permission.of(TENANT_ADMIN));
				roleRegistry.mapPermission(Role.of("ADMIN"), Permission.of(AUDIT_ADMIN));
			}

			GroupMappingRegistry groupRegistry = groupRegistryProvider.getIfAvailable();
			if (groupRegistry != null) {
				groupRegistry.addHierarchy(Group.of("/FINANCE"), Group.of("FINANCE"));
				groupRegistry.mapPermission(Group.of("FINANCE"), Permission.of(REPORT_EXPORT));
			}

			PermissionRegistry permissionRegistry = permissionRegistryProvider.getIfAvailable();
			if (permissionRegistry != null) {
				String controllerResource = SampleProtectedBusinessController.class.getName();
				permissionRegistry.define(PermissionDefinition.of(Permission.of(REPORT_EXPORT),
						Resource.of(controllerResource), Action.of("exportReports")));
				permissionRegistry.define(PermissionDefinition.of(Permission.of(IDENTITY_ADMIN),
						Resource.of("identity"), Action.of("admin")));
				permissionRegistry.define(PermissionDefinition.of(Permission.of(POLICY_ADMIN), Resource.of("policy"),
						Action.of("admin")));
				permissionRegistry.define(PermissionDefinition.of(Permission.of(TENANT_ADMIN), Resource.of("tenant"),
						Action.of("admin")));
				permissionRegistry.define(
						PermissionDefinition.of(Permission.of(AUDIT_ADMIN), Resource.of("audit"), Action.of("admin")));
			}
		};
	}

	/**
	 * Extracts the {@code ownerId} path variable from controller invocations so
	 * {@link OwnershipResolver} evaluates real resource ownership instead of trusting
	 * unvalidated headers or query params.
	 */
	@Bean
	MethodAuthorizationRequestResolver sampleMethodRequestResolver(
			ObjectProvider<TenantContextAccessor> tenantContextAccessors) {
		DefaultMethodAuthorizationRequestResolver fallback = new DefaultMethodAuthorizationRequestResolver();
		return (principal, invocation) -> {
			AuthorizationRequest base = fallback.resolve(principal, invocation);
			String ownerId = extractOwnerId(invocation);
			Resource resource = (ownerId != null) ? Resource.of(base.resource().type(), ownerId) : base.resource();
			AuthorizationRequest.Builder builder = AuthorizationRequest
				.builder(base.principal(), resource, base.action())
				.requiredPermissions(base.requiredPermissions())
				.attributes(base.attributes());
			TenantContextAccessor accessor = tenantContextAccessors.getIfAvailable();
			if (accessor != null) {
				accessor.current().ifPresent(builder::tenant);
			}
			return builder.build();
		};
	}

	@Bean
	OwnershipResolver sampleOwnershipResolver() {
		return request -> request.resource()
			.id()
			.map(id -> id.equals(request.principal().subject())
					|| request.principal().roles().contains("PLATFORM_ADMIN"))
			.orElse(false);
	}

	@Bean
	PlatformAdministrationAuthorizer samplePlatformAdministrationAuthorizer() {
		return principal -> principal.roles().contains("PLATFORM_ADMIN");
	}

	@Bean
	IdentityAdministrationPermissionResolver sampleIdentityPermissionResolver() {
		return op -> IdentityAdministrationPermissionRequirement.of(Resource.of("identity"), Action.of("admin"),
				Permission.of(IDENTITY_ADMIN));
	}

	@Bean
	PolicyAdministrationPermissionResolver samplePolicyPermissionResolver() {
		return op -> PolicyAdministrationPermissionRequirement.of(Resource.of("policy"), Action.of("admin"),
				Permission.of(POLICY_ADMIN));
	}

	@Bean
	TenantAdministrationPermissionResolver sampleTenantPermissionResolver() {
		return op -> TenantAdministrationPermissionRequirement.of(Resource.of("tenant"), Action.of("admin"),
				Permission.of(TENANT_ADMIN));
	}

	@Bean
	AuditAdministrationPermissionResolver sampleAuditPermissionResolver() {
		return op -> AuditAdministrationPermissionRequirement.of(Resource.of("audit"), Action.of("admin"),
				Permission.of(AUDIT_ADMIN));
	}

	@Bean
	@Profile("enterprise")
	JwtAttributeConverter sampleEnterpriseAttributeConverter() {
		return new KeycloakAttributeConverter(List.of("acr", "amr", "scope", "tenant_id", "authorized_tenants",
				"department", "organization", "designation"));
	}

	@Bean
	@Profile("enterprise")
	MfaPolicyRule sampleSensitiveEndpointMfaRule() {
		return new MfaPolicyRule("sensitive-mfa-step-up", Optional.empty(), Optional.empty(), Optional.empty(),
				Optional.empty(), Optional.empty(), Optional.of("/api/business/mfa-protected"), Set.of("urn:mfa:loa2"),
				Set.of("otp"), Optional.of(Duration.ofMinutes(5)));
	}

	private static String extractOwnerId(MethodInvocation invocation) {
		Method method = invocation.getMethod();
		Parameter[] parameters = method.getParameters();
		Object[] args = invocation.getArguments();
		for (int i = 0; i < parameters.length && i < args.length; i++) {
			if ("ownerId".equals(parameters[i].getName()) && args[i] instanceof String id && !id.isBlank()) {
				return id;
			}
		}
		return null;
	}

}
