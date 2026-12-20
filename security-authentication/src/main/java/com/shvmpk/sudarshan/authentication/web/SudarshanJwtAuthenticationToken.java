package com.shvmpk.sudarshan.authentication.web;

import java.util.Collection;
import java.util.Objects;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * {@link JwtAuthenticationToken} carrying the immutable framework
 * {@link AuthenticationContext} without relying on mutable servlet
 * authentication details.
 */
public final class SudarshanJwtAuthenticationToken extends JwtAuthenticationToken {

	private final AuthenticationContext authenticationContext;

	public SudarshanJwtAuthenticationToken(Jwt jwt, Collection<? extends GrantedAuthority> authorities,
			AuthenticationContext authenticationContext) {
		super(Objects.requireNonNull(jwt, "jwt must not be null"), authorities,
				Objects.requireNonNull(authenticationContext, "authenticationContext must not be null").subject());
		this.authenticationContext = authenticationContext;
	}

	/**
	 * Returns the immutable authentication context extracted from the validated
	 * JWT.
	 * @return authentication context
	 */
	public AuthenticationContext authenticationContext() {
		return authenticationContext;
	}

	@Override
	public String toString() {
		return "SudarshanJwtAuthenticationToken[authenticated=" + isAuthenticated()
				+ ", context=" + authenticationContext + "]";
	}

}
