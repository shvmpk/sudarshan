package com.shvmpk.sudarshan.core.tenant;

import java.util.Optional;

import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Read-only accessor for the validated tenant bound to the current execution thread or
 * async task.
 *
 * <p>
 * Allows framework-owned persistence stores and authorization contributors to enforce
 * tenant isolation without compile-time dependencies on {@code security-multitenancy}.
 * </p>
 */
@FunctionalInterface
public interface TenantContextAccessor {

	/**
	 * Returns the currently validated tenant context, if present.
	 * @return optional tenant context
	 */
	Optional<TenantContext> current();

}
