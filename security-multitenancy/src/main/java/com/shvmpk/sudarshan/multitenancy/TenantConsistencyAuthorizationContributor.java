package com.shvmpk.sudarshan.multitenancy;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;
import com.shvmpk.sudarshan.multitenancy.resolution.TenantMembershipValidator;

/**
 * Cross-cutting {@link AuthorizationContributor} enforcing tenant consistency across
 * authentication, ambient tenant context, and authorization requests.
 *
 * <p>
 * Denies immediately when ambient tenant context is absent, when the authorization
 * request names a different tenant than the validated ambient context, or when the
 * authenticated principal is not a member of the active tenant. Abstains only when all
 * tenant invariants pass so downstream RBAC, group, permission, ABAC, and policy
 * contributors decide access.
 * </p>
 */
public final class TenantConsistencyAuthorizationContributor implements AuthorizationContributor {

	private final TenantContextAccessor contextAccessor;

	private final TenantMembershipValidator membershipValidator;

	public TenantConsistencyAuthorizationContributor(TenantContextAccessor contextAccessor,
			TenantMembershipValidator membershipValidator) {
		this.contextAccessor = Objects.requireNonNull(contextAccessor, "contextAccessor must not be null");
		this.membershipValidator = Objects.requireNonNull(membershipValidator, "membershipValidator must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Optional<TenantContext> ambient = this.contextAccessor.current();
		if (ambient == null || ambient.isEmpty()) {
			return AuthorizationDecision.deny(TenantReasonCodes.TENANT_REQUIRED);
		}
		TenantContext active = ambient.get();
		if (request.tenant().isPresent() && !request.tenant().get().equals(active)) {
			return AuthorizationDecision.deny(TenantReasonCodes.TENANT_CONTEXT_MISMATCH);
		}
		if (!this.membershipValidator.isMember(request.principal(), active)) {
			return AuthorizationDecision.deny(TenantReasonCodes.TENANT_ACCESS_DENIED);
		}
		return AuthorizationDecision.abstain(TenantReasonCodes.TENANT_MATCHED);
	}

}
