package com.shvmpk.sudarshan.authorization.annotations;

import java.util.Optional;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.springframework.security.core.Authentication;

/**
 * Resolves the immutable framework {@link AuthenticationContext} from the Spring Security
 * authentication established for a method invocation.
 *
 * <p>
 * Implementations must only accept authenticated principals established by trusted
 * framework authentication, never anonymous or unvalidated data. Returning an empty
 * result denies the invocation.
 * </p>
 */
@FunctionalInterface
public interface MethodPrincipalResolver {

	/**
	 * Resolves the framework authentication context.
	 * @param authentication Spring Security authentication, or {@code null}
	 * @return immutable authentication context when trusted, otherwise empty
	 */
	Optional<AuthenticationContext> resolve(Authentication authentication);

}
