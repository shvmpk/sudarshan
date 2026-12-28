package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Requires the authenticated principal to belong to every listed application-defined
 * group.
 *
 * <p>
 * Group membership, hierarchy, and mappings are evaluated dynamically through the
 * configured group mapping registry and trusted membership sources via method security.
 * Missing groups deny.
 * </p>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.METHOD, ElementType.TYPE })
public @interface RequireGroup {

	/**
	 * Application-defined group names or paths; all must be satisfied.
	 * @return group names or paths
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
