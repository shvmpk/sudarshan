package com.shvmpk.sudarshan.authentication.web;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Builds deny-by-default {@link CorsConfigurationSource} instances using
 * explicit {@code http(s)} origins only.
 *
 * <p>Wildcard origins and {@code allowedOriginPatterns} are never used,
 * including when credentials are enabled. When no origins are configured, all
 * cross-origin requests are denied.</p>
 */
public final class SudarshanCorsConfigurationFactory {

	public static final List<String> DEFAULT_ALLOWED_METHODS = List.of(
			"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD");

	public static final List<String> DEFAULT_ALLOWED_HEADERS = List.of(
			"Authorization", "Content-Type", "Accept", "Origin",
			"X-Correlation-ID", "X-Tenant-Id", "X-XSRF-TOKEN");

	public static final List<String> DEFAULT_EXPOSED_HEADERS = List.of("X-Correlation-ID");

	public static final Duration DEFAULT_MAX_AGE = Duration.ofHours(1);

	private SudarshanCorsConfigurationFactory() {
	}

	/**
	 * Creates a {@link CorsConfigurationSource} enforcing explicit origins.
	 * @param allowedOrigins explicit allowed origins; empty denies all origins
	 * @param allowCredentials whether credentialed cross-origin requests are
	 * allowed for the explicit origins
	 * @return configured CORS source
	 */
	public static CorsConfigurationSource create(List<String> allowedOrigins, boolean allowCredentials) {
		List<String> sanitizedOrigins = validateOrigins(allowedOrigins);
		CorsConfiguration configuration = new CorsConfiguration();
		configuration.setAllowedOrigins(sanitizedOrigins);
		configuration.setAllowedMethods(DEFAULT_ALLOWED_METHODS);
		configuration.setAllowedHeaders(DEFAULT_ALLOWED_HEADERS);
		configuration.setExposedHeaders(DEFAULT_EXPOSED_HEADERS);
		configuration.setAllowCredentials(allowCredentials && !sanitizedOrigins.isEmpty());
		configuration.setMaxAge(DEFAULT_MAX_AGE);

		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		source.registerCorsConfiguration("/**", configuration);
		return source;
	}

	private static List<String> validateOrigins(List<String> allowedOrigins) {
		if (allowedOrigins == null || allowedOrigins.isEmpty()) {
			return List.of();
		}
		List<String> result = new ArrayList<>(allowedOrigins.size());
		for (String origin : allowedOrigins) {
			if (!isExplicitOrigin(origin)) {
				throw new IllegalArgumentException(
						"CORS allowed origins must contain only explicit http(s) origins without wildcards");
			}
			result.add(origin.trim());
		}
		return List.copyOf(result);
	}

	private static boolean isExplicitOrigin(String origin) {
		if (origin == null || origin.isBlank() || origin.contains("*")) {
			return false;
		}
		try {
			URI uri = new URI(origin.trim());
			String scheme = uri.getScheme();
			if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
				return false;
			}
			String path = uri.getPath();
			return uri.getHost() != null
					&& uri.getRawUserInfo() == null
					&& uri.getRawQuery() == null
					&& uri.getRawFragment() == null
					&& (path == null || path.isEmpty());
		}
		catch (URISyntaxException ex) {
			return false;
		}
	}

}
