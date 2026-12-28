package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;

import com.shvmpk.sudarshan.core.context.CorrelationId;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Establishes a safe correlation ID for every servlet request, propagates it to Spring
 * Security and MVC error handling, echoes it in the response header, and guarantees
 * cleanup even when the filter chain fails.
 *
 * <p>
 * Runs at the highest precedence so authentication entry points, access-denied handlers,
 * and MVC exception handlers observe the same correlation identifier.
 * </p>
 */
@Order(Ordered.HIGHEST_PRECEDENCE)
public class CorrelationIdFilter extends OncePerRequestFilter {

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		CorrelationId correlationId = CorrelationIdContext
			.incomingOrDefault(request.getHeader(CorrelationIdContext.HEADER_NAME));
		String previousMdc = MDC.get(CorrelationId.MDC_KEY);
		try {
			CorrelationIdContext.bind(request, correlationId);
			response.setHeader(CorrelationIdContext.HEADER_NAME, correlationId.value());
			filterChain.doFilter(request, response);
		}
		finally {
			CorrelationIdContext.clear(request);
			if (previousMdc != null) {
				MDC.put(CorrelationId.MDC_KEY, previousMdc);
			}
		}
	}

}
