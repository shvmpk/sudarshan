package com.shvmpk.sudarshan.multitenancy.resolution;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

/**
 * Coordinates ordered {@link TenantResolver} strategies with strict ambiguity and
 * cross-tenant consistency rejection.
 *
 * <p>
 * Every applicable resolver must agree on the same tenant; disagreement, missing
 * resolution, or failing resolvers fail closed. When an authenticated principal also
 * carries a trusted membership validator check, membership is double-checked before
 * returning.
 * </p>
 */
public final class TenantResolutionChain {

	private final List<TenantResolver> resolvers;

	private final TenantMembershipValidator membershipValidator;

	public TenantResolutionChain(List<TenantResolver> resolvers) {
		this(resolvers, null);
	}

	public TenantResolutionChain(List<TenantResolver> resolvers, TenantMembershipValidator membershipValidator) {
		Objects.requireNonNull(resolvers, "resolvers must not be null");
		if (resolvers.isEmpty()) {
			throw new IllegalArgumentException("at least one TenantResolver is required");
		}
		this.resolvers = List.copyOf(resolvers);
		this.membershipValidator = membershipValidator;
	}

	/**
	 * Resolves and validates a single tenant context for the request.
	 * @param request resolution input
	 * @return validated tenant context
	 * @throws SudarshanException when missing, ambiguous, or unauthorized
	 */
	public TenantContext resolveRequired(TenantResolutionRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		TenantContext resolved = null;
		for (TenantResolver resolver : this.resolvers) {
			Optional<TenantContext> candidate;
			try {
				candidate = resolver.resolve(request);
			}
			catch (SudarshanException failure) {
				throw failure;
			}
			catch (RuntimeException failure) {
				throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED, failure);
			}
			if (candidate == null) {
				throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
			}
			if (candidate.isEmpty()) {
				continue;
			}
			if (resolved == null) {
				resolved = candidate.get();
			}
			else if (!resolved.equals(candidate.get())) {
				throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
			}
		}
		if (resolved == null) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
		}
		if (this.membershipValidator != null && request.authentication().isPresent()
				&& !this.membershipValidator.isMember(request.authentication().get(), resolved)) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		return resolved;
	}

}
