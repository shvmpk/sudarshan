package com.shvmpk.sudarshan.authentication.jwt;

import java.util.Collection;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Configurable extractor for roles from an already validated {@link Jwt}. Implementations
 * must read only trusted claims and must not perform I/O.
 */
@FunctionalInterface
public interface JwtRoleConverter {

	/**
	 * Extracts roles from the validated token.
	 * @param jwt validated JWT
	 * @return roles; an empty collection when none apply
	 */
	Collection<String> convert(Jwt jwt);

}
