package com.shvmpk.sudarshan.exceptions;

import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.ratelimit.RateLimitDecision;
import com.shvmpk.sudarshan.core.ratelimit.RateLimitRequest;
import com.shvmpk.sudarshan.core.ratelimit.RateLimiter;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class RateLimitFilterTest {

	private final ErrorResponseWriter writer = new ErrorResponseWriter();

	@Test
	void allowsRequestWhenRateLimiterPermits() throws Exception {
		AtomicReference<RateLimitRequest> captured = new AtomicReference<>();
		RateLimiter limiter = request -> {
			captured.set(request);
			return RateLimitDecision.allow();
		};
		RateLimitFilter filter = new RateLimitFilter(limiter, this.writer);
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/items");
		request.setRemoteAddr("198.51.100.4");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "rate-corr-ok");
		MockHttpServletResponse response = new MockHttpServletResponse();
		MockFilterChain chain = new MockFilterChain();

		filter.doFilter(request, response, chain);

		assertNotNull(chain.getRequest());
		assertEquals("POST", captured.get().method());
		assertEquals("/api/items", captured.get().path());
		assertEquals("198.51.100.4", captured.get().remoteAddress().orElseThrow());
		assertEquals("rate-corr-ok", captured.get().correlationId().orElseThrow());
	}

	@Test
	void deniesWithSafe429AndRetryAfterWhenThrottled() throws Exception {
		RateLimitFilter filter = new RateLimitFilter(request -> RateLimitDecision.deny(30L), this.writer);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "rate-corr-429");
		MockHttpServletResponse response = new MockHttpServletResponse();
		MockFilterChain chain = new MockFilterChain();

		filter.doFilter(request, response, chain);

		assertNull(chain.getRequest());
		assertEquals("30", response.getHeader(HttpHeaders.RETRY_AFTER));
		ErrorContractTestSupport.assertErrorContract(response, 429, SecurityErrorCode.TOO_MANY_REQUESTS,
				"/api/items", "rate-corr-429");
	}

	@Test
	void failsClosedWithSafe503WhenRateLimiterThrowsOrReturnsNull() throws Exception {
		RateLimitFilter throwingFilter = new RateLimitFilter(
				request -> {
					throw new IllegalStateException("redis-secret-url");
				}, this.writer);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "rate-corr-503");
		MockHttpServletResponse response = new MockHttpServletResponse();
		MockFilterChain chain = new MockFilterChain();

		throwingFilter.doFilter(request, response, chain);

		assertNull(chain.getRequest());
		ErrorContractTestSupport.assertErrorContract(response, 503, SecurityErrorCode.INTEGRATION_UNAVAILABLE,
				"/api/items", "rate-corr-503", "redis-secret-url");

		RateLimitFilter nullFilter = new RateLimitFilter(ignored -> null, this.writer);
		MockHttpServletResponse nullResponse = new MockHttpServletResponse();
		nullFilter.doFilter(request, nullResponse, new MockFilterChain());
		ErrorContractTestSupport.assertErrorContract(nullResponse, 503, SecurityErrorCode.INTEGRATION_UNAVAILABLE,
				"/api/items", "rate-corr-503");
	}

}
