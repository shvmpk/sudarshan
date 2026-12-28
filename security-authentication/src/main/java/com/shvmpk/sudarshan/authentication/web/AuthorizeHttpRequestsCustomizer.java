package com.shvmpk.sudarshan.authentication.web;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;

/**
 * Extension hook allowing optional framework modules or consuming applications to
 * contribute endpoint authorization rules without replacing Sudarshan's deny-by-default
 * {@code SecurityFilterChain}.
 *
 * <p>
 * Customizers execute after disabled OpenAPI deny rules and explicit public paths, and
 * before the final {@code anyRequest().authenticated()} catch-all.
 * </p>
 */
@FunctionalInterface
public interface AuthorizeHttpRequestsCustomizer {

	void customize(AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry registry);

}
