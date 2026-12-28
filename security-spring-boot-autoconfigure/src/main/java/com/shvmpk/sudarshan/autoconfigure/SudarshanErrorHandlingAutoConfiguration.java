package com.shvmpk.sudarshan.autoconfigure;

import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.exceptions.SudarshanAccessDeniedHandler;
import com.shvmpk.sudarshan.exceptions.SudarshanAuthenticationEntryPoint;
import com.shvmpk.sudarshan.exceptions.SudarshanExceptionHandler;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * Basic error contract, correlation ID, and exception handling auto-configuration.
 *
 * <p>
 * These protections are part of the locked Basic tier: no property can disable them.
 * Individual beans are replaceable through {@code @ConditionalOnMissingBean} so
 * applications can customize behavior without weakening the safe response contract.
 * </p>
 */
@AutoConfiguration(after = SudarshanAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({ DispatcherServlet.class, RestControllerAdvice.class, HttpServletRequest.class,
		AuthenticationEntryPoint.class })
public class SudarshanErrorHandlingAutoConfiguration {

	/**
	 * Dedicated safe error response writer with an isolated JSON mapper.
	 * @return error response writer
	 */
	@Bean
	@ConditionalOnMissingBean
	ErrorResponseWriter errorResponseWriter() {
		return new ErrorResponseWriter();
	}

	/**
	 * Servlet filter resolving, propagating, and cleaning up correlation IDs.
	 * @return correlation ID filter
	 */
	@Bean
	@ConditionalOnMissingBean
	CorrelationIdFilter correlationIdFilter() {
		return new CorrelationIdFilter();
	}

	/**
	 * Centralized MVC exception handler emitting the safe error contract.
	 * @param writer error response writer
	 * @return exception handler advice
	 */
	@Bean
	@ConditionalOnMissingBean
	SudarshanExceptionHandler sudarshanExceptionHandler(ErrorResponseWriter writer) {
		return new SudarshanExceptionHandler(writer);
	}

	/**
	 * Spring Security authentication entry point emitting the safe error contract for
	 * unauthenticated or invalidly authenticated requests.
	 * @param writer error response writer
	 * @return authentication entry point
	 */
	@Bean
	@ConditionalOnMissingBean
	SudarshanAuthenticationEntryPoint sudarshanAuthenticationEntryPoint(ErrorResponseWriter writer) {
		return new SudarshanAuthenticationEntryPoint(writer);
	}

	/**
	 * Spring Security access-denied handler emitting the safe error contract for
	 * authenticated but unauthorized requests.
	 * @param writer error response writer
	 * @return access denied handler
	 */
	@Bean
	@ConditionalOnMissingBean
	SudarshanAccessDeniedHandler sudarshanAccessDeniedHandler(ErrorResponseWriter writer) {
		return new SudarshanAccessDeniedHandler(writer);
	}

}
