package com.shvmpk.sudarshan.autoconfigure.multitenancy;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.multitenancy.TenantContextHolder;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;
import com.shvmpk.sudarshan.multitenancy.resolution.TenantResolutionChain;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Servlet filter resolving, validating, binding, and clearing the active
 * {@link TenantContext} per request.
 *
 * <p>
 * Runs after authentication so tenant identity is always validated against the
 * authenticated principal. Missing, ambiguous, unauthorized, or inactive tenants emit the
 * standardized safe JSON error body and halt the chain.
 * {@link TenantContextHolder#clear()} executes unconditionally in {@code finally}.
 * </p>
 */
public final class TenantResolutionFilter extends OncePerRequestFilter {

	private final TenantResolutionChain resolutionChain;

	private final ErrorResponseWriter errorResponseWriter;

	private final TenantLifecycleService lifecycleService;

	private final List<String> publicPaths;

	private final AntPathMatcher pathMatcher = new AntPathMatcher();

	public TenantResolutionFilter(TenantResolutionChain resolutionChain, ErrorResponseWriter errorResponseWriter,
			TenantLifecycleService lifecycleService, List<String> publicPaths) {
		this.resolutionChain = Objects.requireNonNull(resolutionChain, "resolutionChain must not be null");
		this.errorResponseWriter = Objects.requireNonNull(errorResponseWriter, "errorResponseWriter must not be null");
		this.lifecycleService = lifecycleService;
		this.publicPaths = (publicPaths != null) ? List.copyOf(publicPaths) : List.of();
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		String path = request.getRequestURI();
		for (String pattern : this.publicPaths) {
			if (this.pathMatcher.match(pattern, path)) {
				return true;
			}
		}
		return false;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		TenantContextHolder.clear();
		try {
			TenantResolutionRequest.Builder builder = TenantResolutionRequest.builder();
			Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
			if (authentication instanceof SudarshanJwtAuthenticationToken token) {
				builder.authentication(token.authenticationContext());
			}
			String host = request.getServerName();
			if (host != null && !host.isBlank()) {
				builder.host(host);
			}
			Map<String, List<String>> headers = new LinkedHashMap<>();
			Enumeration<String> names = request.getHeaderNames();
			while (names != null && names.hasMoreElements()) {
				String name = names.nextElement();
				headers.put(name, Collections.list(request.getHeaders(name)));
			}
			builder.headers(headers);

			TenantContext resolved = this.resolutionChain.resolveRequired(builder.build());
			if (this.lifecycleService != null) {
				this.lifecycleService.assertActiveIfRegistered(resolved);
			}
			TenantContextHolder.bind(resolved);
			filterChain.doFilter(request, response);
		}
		catch (SudarshanException failure) {
			this.errorResponseWriter.write(request, response, failure.errorCode());
		}
		finally {
			TenantContextHolder.clear();
		}
	}

}
