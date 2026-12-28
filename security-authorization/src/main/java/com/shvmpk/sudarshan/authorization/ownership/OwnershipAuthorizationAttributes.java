package com.shvmpk.sudarshan.authorization.ownership;

import java.util.Objects;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Helpers for storing the framework ownership requirement on an
 * {@link AuthorizationRequest}.
 */
public final class OwnershipAuthorizationAttributes {

	/** Attribute key marking that the principal must own the requested resource. */
	public static final String REQUIRE_OWNERSHIP = "com.shvmpk.sudarshan.authorization.ownership.required";

	private OwnershipAuthorizationAttributes() {
	}

	/**
	 * Marks a request builder as requiring resource ownership.
	 * @param builder request builder
	 * @return the same builder
	 */
	public static AuthorizationRequest.Builder requiredOwnership(AuthorizationRequest.Builder builder) {
		Objects.requireNonNull(builder, "builder must not be null");
		builder.attribute(REQUIRE_OWNERSHIP, Boolean.TRUE);
		return builder;
	}

	/**
	 * Returns whether the request requires resource ownership.
	 * @param request authorization request
	 * @return {@code true} when ownership is required
	 */
	public static boolean requiresOwnership(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Object value = request.attributes().get(REQUIRE_OWNERSHIP);
		if (value == null) {
			return false;
		}
		if (!(value instanceof Boolean required)) {
			throw new IllegalArgumentException("ownership requirement attribute is invalid");
		}
		return required;
	}

}
