package com.shvmpk.sudarshan.authentication.jwt;

import java.util.Collection;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Configurable extractor for groups from an already validated {@link Jwt}.
 * Implementations must read only trusted claims and must not perform I/O.
 */
@FunctionalInterface
public interface JwtGroupConverter {

	/**
	 * Extracts groups from the validated token.
	 * @param jwt validated JWT
	 * @return groups; an empty collection when none apply
	 */
	Collection<String> convert(Jwt jwt);

}
