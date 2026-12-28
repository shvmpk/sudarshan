package com.shvmpk.sudarshan.policy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;

/**
 * Shared immutable fixtures for policy tests.
 */
final class PolicyFixtures {

	static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

	private PolicyFixtures() {
	}

	static Clock fixedClock() {
		return Clock.fixed(NOW, ZoneOffset.UTC);
	}

	static PolicyDefinition policy(String policyId, PolicyScope scope, int priority, PolicyEffect effect,
			PolicyRule... rules) {
		return new PolicyDefinition(policyId, "Policy " + policyId, scope, priority, effect,
				PolicySpecification.of(List.of(rules)).toMap());
	}

	static PolicyRule permissionRule(String permission) {
		return PolicyRule.builder().permission(permission).build();
	}

	static AuthorizationRequest request(AuthenticationContext principal, String resourceType, String resourceId,
			String action, String tenantId, String applicationId, Collection<Permission> permissions,
			Map<String, Object> attributes) {
		AuthorizationRequest.Builder builder = AuthorizationRequest
			.builder(principal, resourceId != null ? Resource.of(resourceType, resourceId) : Resource.of(resourceType),
					Action.of(action))
			.requiredPermissions(permissions)
			.attributes(attributes);
		if (tenantId != null) {
			builder.tenant(TenantContext.of(tenantId));
		}
		if (applicationId != null) {
			builder.applicationId(applicationId);
		}
		return builder.build();
	}

	static AuthorizationRequest request(AuthenticationContext principal, String resourceType, String action,
			Collection<Permission> permissions) {
		return request(principal, resourceType, null, action, null, null, permissions, Map.of());
	}

	static AuthorizationRequest request(AuthenticationContext principal, String resourceType, String action,
			Permission permission) {
		return request(principal, resourceType, action, List.of(permission));
	}

}
