package com.shvmpk.sudarshan.authentication.web;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.header.writers.CrossOriginOpenerPolicyHeaderWriter.CrossOriginOpenerPolicy;
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter.HeaderValue;

/**
 * Applies Sudarshan's secure HTTP response header baseline.
 */
public final class SudarshanSecurityHeaders {

	public static final String CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'";

	public static final String PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=()";

	public static final long HSTS_MAX_AGE_SECONDS = 31_536_000L;

	private SudarshanSecurityHeaders() {
	}

	/**
	 * Configures secure default headers on {@link HeadersConfigurer}.
	 * @param headers Spring Security headers configurer
	 */
	public static void apply(HeadersConfigurer<HttpSecurity> headers) {
		headers
			.contentTypeOptions(Customizer.withDefaults())
			.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
			.httpStrictTransportSecurity(hsts -> hsts
				.includeSubDomains(true)
				.maxAgeInSeconds(HSTS_MAX_AGE_SECONDS))
			.referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER))
			.cacheControl(Customizer.withDefaults())
			.contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
			.permissionsPolicyHeader(permissions -> permissions.policy(PERMISSIONS_POLICY))
			.xssProtection(xss -> xss.headerValue(HeaderValue.DISABLED))
			.crossOriginOpenerPolicy(coop -> coop.policy(CrossOriginOpenerPolicy.SAME_ORIGIN))
			.crossOriginResourcePolicy(corp -> corp.policy(CrossOriginResourcePolicy.SAME_ORIGIN));
	}

}
