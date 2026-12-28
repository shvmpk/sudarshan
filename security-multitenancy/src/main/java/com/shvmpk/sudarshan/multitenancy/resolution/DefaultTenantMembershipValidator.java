package com.shvmpk.sudarshan.multitenancy.resolution;

import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Default {@link TenantMembershipValidator} inspecting trusted token-derived attributes
 * on {@link AuthenticationContext}.
 *
 * <p>
 * Accepts a candidate tenant only if it matches the configured single-value or collection
 * tenant claim on the authenticated identity. Never trusts unvalidated headers or missing
 * claims.
 * </p>
 */
public final class DefaultTenantMembershipValidator implements TenantMembershipValidator {

	private final List<String> trustedClaimNames;

	public DefaultTenantMembershipValidator() {
		this(List.of("tenant_id", "tenants", "authorized_tenants"));
	}

	public DefaultTenantMembershipValidator(List<String> trustedClaimNames) {
		Objects.requireNonNull(trustedClaimNames, "trustedClaimNames must not be null");
		if (trustedClaimNames.isEmpty()) {
			throw new IllegalArgumentException("trustedClaimNames must not be empty");
		}
		this.trustedClaimNames = List.copyOf(trustedClaimNames);
	}

	@Override
	public boolean isMember(AuthenticationContext authentication, TenantContext candidateTenant) {
		if (authentication == null || candidateTenant == null) {
			return false;
		}
		String expected = candidateTenant.tenantId();
		for (String claimName : this.trustedClaimNames) {
			Object value = authentication.attributes().get(claimName);
			if (value instanceof String str && expected.equals(str.trim())) {
				return true;
			}
			if (value instanceof Collection<?> collection) {
				for (Object element : collection) {
					if (element instanceof String str && expected.equals(str.trim())) {
						return true;
					}
				}
			}
		}
		return false;
	}

}
