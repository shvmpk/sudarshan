package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.Objects;

import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.ratelimit.RateLimitDecision;
import com.shvmpk.sudarshan.core.ratelimit.RateLimitRequest;
import com.shvmpk.sudarshan.core.ratelimit.RateLimiter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Servlet filter bridging the optional {@link RateLimiter} SPI to Sudarshan's
 * safe error response contract.
 *
 * <p>Denials return HTTP {@code 429} with an optional {@code Retry-After}
 * header. Unexpected exceptions thrown by a rate limiter fail closed with HTTP
 * {@code 503} without leaking exception messages or client metadata.</p>
 */
public class RateLimitFilter extends OncePerRequestFilter {

	private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);

	private final RateLimiter rateLimiter;

	private final ErrorResponseWriter writer;

	public RateLimitFilter(RateLimiter rateLimiter, ErrorResponseWriter writer) {
		this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter must not be null");
		this.writer = Objects.requireNonNull(writer, "writer must not be null");
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		CorrelationId correlationId = CorrelationIdContext.resolve(request);
		RateLimitRequest rateLimitRequest = new RateLimitRequest(
				request.getMethod(),
				safePath(request),
				request.getRemoteAddr(),
				correlationId.value());
		RateLimitDecision decision;
		try {
			decision = this.rateLimiter.evaluate(rateLimitRequest);
			if (decision == null) {
				throw new IllegalStateException("RateLimiter returned null");
			}
		}
		catch (RuntimeException ex) {
			log.error("Rate limiter evaluation failed closed [correlationId={}, exception={}]",
					correlationId.value(), ex.getClass().getName());
			this.writer.write(request, response, SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			return;
		}
		if (!decision.allowed()) {
			if (decision.retryAfterSeconds() > 0L) {
				response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(decision.retryAfterSeconds()));
			}
			this.writer.write(request, response, SecurityErrorCode.TOO_MANY_REQUESTS);
			return;
		}
		filterChain.doFilter(request, response);
	}

	private static String safePath(HttpServletRequest request) {
		String uri = request.getRequestURI();
		return (uri == null || uri.isBlank()) ? "/" : uri;
	}

}
