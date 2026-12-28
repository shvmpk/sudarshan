package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Requires the authenticated principal to own the requested resource.
 *
 * <p>
 * Ownership is delegated to the configured ownership SPI
 * ({@code com.shvmpk.sudarshan.core.authorization.OwnershipResolver}); the owning
 * capability normally comes from ABAC. Missing ownership support or a non-owning
 * principal denies. Optional {@link #resource()} and {@link #action()} values identify
 * the requested resource and action.
 * </p>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.METHOD, ElementType.TYPE })
public @interface RequireOwnership {

	/**
	 * Optional resource type or name; blank uses the request resolver default.
	 * @return resource type or name
	 */
	String resource() default "";

	/**
	 * Optional action name; blank uses the request resolver default.
	 * @return action name
	 */
	String action() default "";

}
