package com.shvmpk.sudarshan.authentication.web;

import java.util.List;
import java.util.Objects;

import com.shvmpk.sudarshan.authentication.jwt.JwtAuthenticationContextFactory;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Converts a validated {@link Jwt} into a {@link SudarshanJwtAuthenticationToken}
 * carrying the immutable {@link AuthenticationContext}.
 *
 * <p>
 * In the Basic tier, granted authorities stay empty because RBAC, group, and permission
 * authorization modules are optional and disabled by default.
 * </p>
 */
public class SudarshanJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

	private final JwtAuthenticationContextFactory contextFactory;

	public SudarshanJwtAuthenticationConverter(JwtAuthenticationContextFactory contextFactory) {
		this.contextFactory = Objects.requireNonNull(contextFactory, "contextFactory must not be null");
	}

	@Override
	public AbstractAuthenticationToken convert(Jwt jwt) {
		AuthenticationContext context = this.contextFactory.convert(jwt);
		return new SudarshanJwtAuthenticationToken(jwt, List.of(), context);
	}

}
