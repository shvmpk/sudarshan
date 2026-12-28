package com.shvmpk.sudarshan.autoconfigure.validation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

/**
 * Validates that CORS origins are explicit and never use wildcards.
 */
@Documented
@Constraint(validatedBy = CorsConfigurationValidator.class)
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidCorsConfiguration {

	String message() default ValidationMessages.CORS_ORIGINS_INVALID;

	Class<?>[] groups() default {};

	Class<? extends Payload>[] payload() default {};

}
