package com.shvmpk.sudarshan.multitenancy.resolution;

import java.util.Collection;
import java.util.LinkedHashSet;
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
 * Resolves the tenant strictly from a validated JWT claim mapped onto
 * {@link AuthenticationContext#attributes()}.
 */
public final class TokenClaimTenantResolver implements TenantResolver {

	private final String claimName;

	public TokenClaimTenantResolver(String claimName) {
		this.claimName = ImmutableData.requireText(claimName, "claimName", 255);
	}

	public String claimName() {
		return this.claimName;
	}

	@Override
	public Optional<TenantContext> resolve(TenantResolutionRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Optional<AuthenticationContext> auth = request.authentication();
		if (auth.isEmpty()) {
			return Optional.empty();
		}
		Object raw = auth.get().attributes().get(this.claimName);
		if (raw == null) {
			return Optional.empty();
		}
		if (raw instanceof String value) {
			return parseSingle(value);
		}
		if (raw instanceof Collection<?> collection) {
			Set<String> candidates = new LinkedHashSet<>();
			for (Object element : collection) {
				if (!(element instanceof String str) || str.isBlank()) {
					throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
				}
				candidates.add(str.trim());
			}
			if (candidates.isEmpty()) {
				return Optional.empty();
			}
			if (candidates.size() > 1) {
				throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
			}
			return parseSingle(candidates.iterator().next());
		}
		throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
	}

	private static Optional<TenantContext> parseSingle(String value) {
		if (value == null || value.isBlank()) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
		}
		try {
			return Optional.of(TenantContext.of(value.trim()));
		}
		catch (IllegalArgumentException failure) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED, failure);
		}
	}

}
