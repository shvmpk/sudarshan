package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;

import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;
import com.shvmpk.sudarshan.authentication.web.AuthorizeHttpRequestsCustomizer;
import com.shvmpk.sudarshan.authentication.web.CsrfProtectionMode;
import com.shvmpk.sudarshan.authentication.web.PostAuthenticationFilter;
import com.shvmpk.sudarshan.authentication.web.SudarshanCorsConfigurationFactory;
import com.shvmpk.sudarshan.authentication.web.SudarshanCsrfProtectionMatcher;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationConverter;
import com.shvmpk.sudarshan.authentication.web.SudarshanSecurityHeaders;
import com.shvmpk.sudarshan.authentication.web.SudarshanSecurityPaths;
import com.shvmpk.sudarshan.autoconfigure.config.ApiProperties;
import com.shvmpk.sudarshan.autoconfigure.config.CorsProperties;
import com.shvmpk.sudarshan.autoconfigure.config.OpenApiProperties;
import com.shvmpk.sudarshan.core.ratelimit.RateLimiter;
import com.shvmpk.sudarshan.exceptions.ErrorResponseWriter;
import com.shvmpk.sudarshan.exceptions.RateLimitFilter;
import com.shvmpk.sudarshan.exceptions.SudarshanAccessDeniedHandler;
import com.shvmpk.sudarshan.exceptions.SudarshanAuthenticationEntryPoint;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.cors.CorsConfigurationSource;

/**
 * Basic deny-by-default {@link SecurityFilterChain} and API security baseline
 * auto-configuration.
 *
 * <p>
 * Runs after configuration binding, error handling, and JWT decoder setup, and before
 * Spring Boot's default servlet web security auto-configuration. Enforces explicit CORS,
 * mode-appropriate CSRF protection without blanket disabling, secure HTTP headers,
 * disabled-by-default OpenAPI endpoints, optional {@link RateLimiter} filtering, and the
 * standardized 401/403 error contract.
 * </p>
 */
@AutoConfiguration(
		after = { SudarshanAutoConfiguration.class, SudarshanErrorHandlingAutoConfiguration.class,
				SudarshanJwtAutoConfiguration.class },
		before = SudarshanOptionalFeatureAutoConfiguration.class,
		beforeName = "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({ SecurityFilterChain.class, HttpSecurity.class, JwtDecoder.class,
		SudarshanAuthenticationEntryPoint.class, SudarshanJwtAuthenticationConverter.class })
public class SudarshanSecurityFilterChainAutoConfiguration {

	/**
	 * Deny-by-default CORS configuration source built from explicit validated origins
	 * only.
	 * @param cors CORS properties
	 * @return CORS configuration source
	 */
	@Bean
	@ConditionalOnMissingBean(CorsConfigurationSource.class)
	CorsConfigurationSource sudarshanCorsConfigurationSource(CorsProperties cors) {
		return SudarshanCorsConfigurationFactory.create(cors.getAllowedOrigins(), cors.isAllowCredentials());
	}

	/**
	 * Converts validated JWTs into {@code SudarshanJwtAuthenticationToken} instances
	 * carrying the immutable framework authentication context.
	 * @param contextFactory JWT authentication context factory
	 * @return JWT authentication converter
	 */
	@Bean
	@ConditionalOnMissingBean(SudarshanJwtAuthenticationConverter.class)
	SudarshanJwtAuthenticationConverter sudarshanJwtAuthenticationConverter(
			JwtAuthenticationContextFactory contextFactory) {
		return new SudarshanJwtAuthenticationConverter(contextFactory);
	}

	/**
	 * Basic deny-by-default resource-server security filter chain.
	 * @param http HTTP security builder
	 * @param corsConfigurationSource explicit CORS configuration source
	 * @param jwtDecoder validated JWT decoder
	 * @param jwtAuthenticationConverter JWT-to-authentication converter
	 * @param entryPoint safe 401 authentication entry point
	 * @param accessDeniedHandler safe 403 access-denied handler
	 * @param errorResponseWriter safe error writer for optional rate limiting
	 * @param api API baseline properties
	 * @param openApi OpenAPI security properties
	 * @param rateLimiterProvider optional rate-limiter integration bean
	 * @param authorizeCustomizers optional endpoint authorization customizers
	 * @return configured security filter chain
	 * @throws Exception if Spring Security fails to build the chain
	 */
	@Bean
	@ConditionalOnMissingBean(SecurityFilterChain.class)
	SecurityFilterChain sudarshanSecurityFilterChain(HttpSecurity http, CorsConfigurationSource corsConfigurationSource,
			JwtDecoder jwtDecoder, SudarshanJwtAuthenticationConverter jwtAuthenticationConverter,
			SudarshanAuthenticationEntryPoint entryPoint, SudarshanAccessDeniedHandler accessDeniedHandler,
			ErrorResponseWriter errorResponseWriter, ApiProperties api, OpenApiProperties openApi,
			ObjectProvider<RateLimiter> rateLimiterProvider,
			ObjectProvider<AuthorizeHttpRequestsCustomizer> authorizeCustomizers,
			ObjectProvider<PostAuthenticationFilter> postAuthenticationFilters) throws Exception {
		CsrfProtectionMode csrfMode = (api.getCsrfMode() != null) ? api.getCsrfMode()
				: CsrfProtectionMode.STATELESS_BEARER;

		CookieCsrfTokenRepository csrfTokenRepository = CookieCsrfTokenRepository.withHttpOnlyFalse();
		csrfTokenRepository.setCookieCustomizer(cookie -> cookie.sameSite("Lax"));
		RequestMatcher csrfMatcher = (csrfMode == CsrfProtectionMode.COOKIE_SESSION) ? CsrfFilter.DEFAULT_CSRF_MATCHER
				: new SudarshanCsrfProtectionMatcher();

		http.httpBasic(basic -> basic.disable())
			.formLogin(form -> form.disable())
			.logout(logout -> logout.disable())
			.cors(cors -> cors.configurationSource(corsConfigurationSource))
			.csrf(csrf -> {
				csrf.csrfTokenRepository(csrfTokenRepository);
				csrf.csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler());
				csrf.requireCsrfProtectionMatcher(csrfMatcher);
				// Prevent OAuth2ResourceServerConfigurer's default bearer CSRF override
				// from bypassing CSRF in cookie-session mode or when an HttpSession
				// exists.
				csrf.addObjectPostProcessor(new ObjectPostProcessor<CsrfFilter>() {
					@Override
					public <O extends CsrfFilter> O postProcess(O filter) {
						filter.setRequireCsrfProtectionMatcher(csrfMatcher);
						return filter;
					}
				});
			})
			.sessionManagement(session -> {
				if (csrfMode == CsrfProtectionMode.COOKIE_SESSION) {
					session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
						.sessionFixation(fixation -> fixation.changeSessionId());
				}
				else {
					session.sessionCreationPolicy(SessionCreationPolicy.STATELESS);
				}
			})
			.headers(SudarshanSecurityHeaders::apply)
			.exceptionHandling(exceptions -> exceptions.authenticationEntryPoint(entryPoint)
				.accessDeniedHandler(accessDeniedHandler))
			.oauth2ResourceServer(oauth2 -> oauth2
				.jwt(jwt -> jwt.decoder(jwtDecoder).jwtAuthenticationConverter(jwtAuthenticationConverter))
				.authenticationEntryPoint(entryPoint)
				.accessDeniedHandler(accessDeniedHandler));

		RateLimiter rateLimiter = rateLimiterProvider.getIfAvailable();
		if (rateLimiter != null) {
			http.addFilterBefore(new RateLimitFilter(rateLimiter, errorResponseWriter),
					BearerTokenAuthenticationFilter.class);
		}

		// Register in reverse order because Spring Security's addFilterAfter places each
		// newly added filter immediately after the anchor filter.
		List<PostAuthenticationFilter> postFilters = postAuthenticationFilters.orderedStream().toList();
		for (int i = postFilters.size() - 1; i >= 0; i--) {
			http.addFilterAfter(postFilters.get(i).filter(), BearerTokenAuthenticationFilter.class);
		}

		List<AuthorizeHttpRequestsCustomizer> customizers = authorizeCustomizers.orderedStream().toList();
		http.authorizeHttpRequests(auth -> {
			if (!openApi.isEnabled()) {
				auth.requestMatchers(SudarshanSecurityPaths.OPENAPI_PATHS).denyAll();
			}
			if (!api.getPublicPaths().isEmpty()) {
				auth.requestMatchers(api.getPublicPaths().toArray(String[]::new)).permitAll();
			}
			for (AuthorizeHttpRequestsCustomizer customizer : customizers) {
				customizer.customize(auth);
			}
			auth.anyRequest().authenticated();
		});

		return http.build();
	}

}
