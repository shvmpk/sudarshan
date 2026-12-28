package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Requires the authenticated principal to hold every listed application-defined
 * permission.
 *
 * <p>
 * Permissions are evaluated dynamically through the configured permission registry and
 * grant sources via method security. Missing, unknown, or inapplicable permissions deny.
 * Optional {@link #resource()} and {@link #action()} values identify the requested
 * resource and action; when omitted, the configured method authorization request resolver
 * supplies them from the declaring class and method.
 * </p>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.METHOD, ElementType.TYPE })
public @interface RequirePermission {

	/**
	 * Application-defined permission names; all must be satisfied.
	 * @return permission names
	 */
	String[] value();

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
