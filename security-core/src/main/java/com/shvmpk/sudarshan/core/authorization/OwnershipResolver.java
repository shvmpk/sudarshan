package com.shvmpk.sudarshan.core.authorization;

/**
 * Extension point for resolving whether the authenticated principal owns the requested
 * resource for ABAC and ownership authorization.
 *
 * <p>
 * Implementations must derive ownership from trusted application data (for example a
 * validated resource owner lookup), never from unvalidated client input. Returning
 * {@code false} denies ownership. Failures must propagate or return {@code false};
 * calling authorization components fail closed.
 * </p>
 */
@FunctionalInterface
public interface OwnershipResolver {

	/**
	 * Determines whether the authenticated principal in the request owns the requested
	 * resource.
	 * @param request immutable authorization request
	 * @return {@code true} only when ownership is proven; any other result denies
	 */
	boolean isOwner(AuthorizationRequest request);

}
