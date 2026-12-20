package com.shvmpk.sudarshan.authentication.web;

/**
 * Shared path patterns governed by the Basic security filter chain.
 */
public final class SudarshanSecurityPaths {

	/** OpenAPI and Swagger endpoints disabled by default unless explicitly enabled. */
	public static final String[] OPENAPI_PATHS = {
			"/v3/api-docs",
			"/v3/api-docs/**",
			"/swagger-ui.html",
			"/swagger-ui/**",
			"/swagger-resources/**"
	};

	private SudarshanSecurityPaths() {
	}

}
