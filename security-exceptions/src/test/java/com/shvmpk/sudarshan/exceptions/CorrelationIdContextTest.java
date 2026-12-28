package com.shvmpk.sudarshan.exceptions;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.context.CorrelationId;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorrelationIdContextTest {

	@AfterEach
	void clearMdc() {
		MDC.clear();
	}

	@Test
	void filterPropagatesValidIncomingCorrelationIdAndCleansUp() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "  client-corr-123  ");
		MockHttpServletResponse response = new MockHttpServletResponse();
		AtomicReference<CorrelationId> attribute = new AtomicReference<>();
		AtomicReference<String> mdc = new AtomicReference<>();
		CorrelationIdFilter filter = new CorrelationIdFilter();

		filter.doFilter(request, response, (req, res) -> {
			attribute.set((CorrelationId) req.getAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE));
			mdc.set(MDC.get(CorrelationId.MDC_KEY));
		});

		assertEquals(new CorrelationId("client-corr-123"), attribute.get());
		assertEquals("client-corr-123", mdc.get());
		assertEquals("client-corr-123", response.getHeader(CorrelationIdContext.HEADER_NAME));
		assertNull(request.getAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE));
		assertNull(MDC.get(CorrelationId.MDC_KEY));
	}

	@Test
	void filterGeneratesIdentifierWhenHeaderIsMissing() throws Exception {
		assertGeneratedSafely(null);
	}

	@Test
	void filterReplacesMalformedHeaderWithoutReflectingIt() throws Exception {
		assertGeneratedSafely("bad correlation value!");
		assertGeneratedSafely("x".repeat(129));
		assertGeneratedSafely("bad\r\nheader");
	}

	@Test
	void filterRestoresOuterMdcValueAfterRequest() throws Exception {
		MDC.put(CorrelationId.MDC_KEY, "outer-context");
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "inner-request");
		MockHttpServletResponse response = new MockHttpServletResponse();
		CorrelationIdFilter filter = new CorrelationIdFilter();

		try {
			filter.doFilter(request, response,
					(req, res) -> assertEquals("inner-request", MDC.get(CorrelationId.MDC_KEY)));

			assertEquals("outer-context", MDC.get(CorrelationId.MDC_KEY));
			assertNull(request.getAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE));
		}
		finally {
			MDC.clear();
		}
	}

	@Test
	void filterCleansUpWhenDownstreamThrows() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "client-corr-500");
		MockHttpServletResponse response = new MockHttpServletResponse();
		CorrelationIdFilter filter = new CorrelationIdFilter();
		FilterChain failingChain = (req, res) -> {
			assertEquals("client-corr-500", MDC.get(CorrelationId.MDC_KEY));
			throw new ServletException("downstream failure raw secret");
		};

		ServletException failure = assertThrows(ServletException.class,
				() -> filter.doFilter(request, response, failingChain));

		assertEquals("downstream failure raw secret", failure.getMessage());
		assertNull(request.getAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE));
		assertNull(MDC.get(CorrelationId.MDC_KEY));
		assertEquals("client-corr-500", response.getHeader(CorrelationIdContext.HEADER_NAME));
	}

	@Test
	void resolvePrefersRequestAttributeThenMdcThenHeader() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		request.addHeader(CorrelationIdContext.HEADER_NAME, "header-id");
		assertEquals(new CorrelationId("header-id"), CorrelationIdContext.resolve(request));

		MDC.put(CorrelationId.MDC_KEY, "mdc-id");
		assertEquals(new CorrelationId("mdc-id"), CorrelationIdContext.resolve(request));

		request.setAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE, new CorrelationId("attribute-id"));
		assertEquals(new CorrelationId("attribute-id"), CorrelationIdContext.resolve(request));
	}

	@Test
	void resolveGeneratesWhenNoSourceAvailable() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		CorrelationId resolved = CorrelationIdContext.resolve(request);
		assertNotNull(resolved);
		assertFalse(resolved.value().isBlank());
		new CorrelationId(resolved.value());
	}

	@Test
	void incomingOrDefaultTrimsAndRejectsUnsafeValues() {
		assertEquals(new CorrelationId("safe-id"), CorrelationIdContext.incomingOrDefault(" safe-id "));
		assertNotEquals("unsafe id", CorrelationIdContext.incomingOrDefault("unsafe id").value());
		assertTrue(CorrelationIdContext.incomingOrDefault(null)
			.value()
			.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
	}

	private static void assertGeneratedSafely(String rawHeader) throws IOException, ServletException {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports");
		if (rawHeader != null) {
			request.addHeader(CorrelationIdContext.HEADER_NAME, rawHeader);
		}
		MockHttpServletResponse response = new MockHttpServletResponse();
		AtomicReference<CorrelationId> attribute = new AtomicReference<>();
		CorrelationIdFilter filter = new CorrelationIdFilter();

		filter.doFilter(request, response, (req, res) -> {
			attribute.set((CorrelationId) req.getAttribute(CorrelationIdContext.REQUEST_ATTRIBUTE));
			assertEquals(attribute.get().value(), MDC.get(CorrelationId.MDC_KEY));
		});

		CorrelationId generated = attribute.get();
		assertNotNull(generated);
		new CorrelationId(generated.value());
		assertEquals(generated.value(), response.getHeader(CorrelationIdContext.HEADER_NAME));
		if (rawHeader != null) {
			assertNotEquals(rawHeader, generated.value());
			assertFalse(generated.value().contains("bad"));
		}
		assertNull(MDC.get(CorrelationId.MDC_KEY));
	}

}
