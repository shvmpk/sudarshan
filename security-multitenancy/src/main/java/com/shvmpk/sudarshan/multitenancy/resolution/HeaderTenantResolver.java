package com.shvmpk.sudarshan.multitenancy.resolution;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

/**
 * Resolves a candidate tenant from a configured request header and ALWAYS validates it
 * against the authenticated identity via {@link TenantMembershipValidator}.
 *
 * <p>
 * Spoofed headers for unauthorized tenants fail with
 * {@link SecurityErrorCode#TENANT_ACCESS_DENIED}; ambiguous multi-value headers fail with
 * {@link SecurityErrorCode#TENANT_RESOLUTION_FAILED}.
 * </p>
 */
public final class HeaderTenantResolver implements TenantResolver {

	private final String headerName;

	private final TenantMembershipValidator membershipValidator;

	public HeaderTenantResolver(String headerName, TenantMembershipValidator membershipValidator) {
		this.headerName = ImmutableData.requireText(headerName, "headerName", 128);
		this.membershipValidator = Objects.requireNonNull(membershipValidator, "membershipValidator must not be null");
	}

	@Override
	public Optional<TenantContext> resolve(TenantResolutionRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		List<String> values = request.headerValues(this.headerName);
		if (values.isEmpty()) {
			return Optional.empty();
		}
		Set<String> normalized = new LinkedHashSet<>();
		for (String value : values) {
			if (value == null || value.isBlank()) {
				throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
			}
			normalized.add(value.trim());
		}
		if (normalized.size() > 1) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
		}
		TenantContext candidate;
		try {
			candidate = TenantContext.of(normalized.iterator().next());
		}
		catch (IllegalArgumentException failure) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED, failure);
		}
		AuthenticationContext authentication = request.authentication()
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED));
		if (!this.membershipValidator.isMember(authentication, candidate)) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		return Optional.of(candidate);
	}

}
