package com.shvmpk.sudarshan.authentication.jwt;

import java.util.Map;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Configurable extractor for identity attributes from an already validated {@link Jwt}.
 * Implementations must read only trusted claims and must not expose tokens, secrets, or
 * sensitive personal data.
 */
@FunctionalInterface
public interface JwtAttributeConverter {

	/**
	 * Extracts identity attributes from the validated token.
	 * @param jwt validated JWT
	 * @return attributes; an empty map when none apply
	 */
	Map<String, Object> convert(Jwt jwt);

}
