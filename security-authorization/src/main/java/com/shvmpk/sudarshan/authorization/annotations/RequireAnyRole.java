package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Requires the authenticated principal to hold at least one of the listed
 * application-defined roles.
 *
 * <p>
 * Roles include configured hierarchy expansion, trusted role sources, and group-to-role
 * mappings evaluated dynamically through RBAC method security. A principal with none of
 * the roles is denied.
 * </p>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.METHOD, ElementType.TYPE })
public @interface RequireAnyRole {

	/**
	 * Application-defined role names; at least one must be satisfied.
	 * @return role names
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
