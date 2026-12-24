package com.shvmpk.sudarshan.abac;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.abac.attribute.AbacResolvedAttributes;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;

/**
 * Context supplied to custom {@link AbacConditionEvaluator} implementations.
 */
public final class AbacEvaluationContext {

	private final AuthorizationRequest request;

	private final AbacResolvedAttributes attributes;

	/**
	 * Creates an evaluation context.
	 * @param request immutable authorization request
	 * @param attributes resolved attributes
	 */
	public AbacEvaluationContext(AuthorizationRequest request, AbacResolvedAttributes attributes) {
		this.request = Objects.requireNonNull(request, "request must not be null");
		this.attributes = Objects.requireNonNull(attributes, "attributes must not be null");
	}

	public AuthorizationRequest request() {
		return this.request;
	}

	public AbacResolvedAttributes attributes() {
		return this.attributes;
	}

	/**
	 * Finds a resolved attribute value.
	 * @param name canonical attribute name
	 * @return value, or empty when missing
	 */
	public Optional<Object> findAttribute(String name) {
		return this.attributes.find(name);
	}

}
