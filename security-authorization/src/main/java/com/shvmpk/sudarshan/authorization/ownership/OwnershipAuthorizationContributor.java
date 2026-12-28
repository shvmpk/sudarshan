package com.shvmpk.sudarshan.authorization.ownership;

import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationContributor;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;

/**
 * Ownership {@link AuthorizationContributor} evaluating
 * {@link OwnershipAuthorizationAttributes#REQUIRE_OWNERSHIP} requests through the
 * configured {@link OwnershipResolver} SPI.
 *
 * <p>
 * Requests without an ownership requirement abstain. When ownership is required, an
 * absent resolver, a non-owning principal, a {@code null} resolver result, or a failing
 * resolver denies. Ownership is never inferred from client input or unresolved
 * attributes.
 * </p>
 */
public final class OwnershipAuthorizationContributor implements AuthorizationContributor {

	private final OwnershipResolver resolver;

	/**
	 * Creates a contributor with no ownership resolver, denying any request that
	 * explicitly requires ownership.
	 */
	public OwnershipAuthorizationContributor() {
		this.resolver = null;
	}

	/**
	 * Creates a contributor delegating ownership checks to the supplied resolver.
	 * @param resolver ownership resolver from ABAC or application configuration
	 */
	public OwnershipAuthorizationContributor(OwnershipResolver resolver) {
		this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			if (!OwnershipAuthorizationAttributes.requiresOwnership(request)) {
				return AuthorizationDecision.abstain(OwnershipReasonCodes.OWNERSHIP_REQUIREMENT_NOT_APPLICABLE);
			}
			if (this.resolver == null) {
				return AuthorizationDecision.deny(OwnershipReasonCodes.OWNERSHIP_UNAVAILABLE);
			}
			if (this.resolver.isOwner(request)) {
				return AuthorizationDecision.allow(OwnershipReasonCodes.OWNERSHIP_SATISFIED);
			}
			return AuthorizationDecision.deny(OwnershipReasonCodes.OWNERSHIP_REQUIRED_MISSING);
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(OwnershipReasonCodes.OWNERSHIP_EVALUATION_FAILED);
		}
	}

}
