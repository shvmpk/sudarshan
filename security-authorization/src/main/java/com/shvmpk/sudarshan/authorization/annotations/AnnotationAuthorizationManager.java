package com.shvmpk.sudarshan.authorization.annotations;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;

/**
 * Spring Security method-security {@link AuthorizationManager} bridging framework
 * authorization annotations to {@link MethodAuthorizationEvaluator} through the central
 * coordinator.
 *
 * <p>
 * Missing, anonymous, or untrusted principals and any evaluator failure return a denial
 * result so method security throws {@code AuthorizationDeniedException} rather than
 * allowing the invocation.
 * </p>
 */
public final class AnnotationAuthorizationManager implements AuthorizationManager<MethodInvocation> {

	private static final AuthorizationResult ALLOW = new org.springframework.security.authorization.AuthorizationDecision(
			true);

	private static final AuthorizationResult DENY = new org.springframework.security.authorization.AuthorizationDecision(
			false);

	private final MethodPrincipalResolver principalResolver;

	private final MethodAuthorizationEvaluator evaluator;

	/**
	 * Creates a manager using the supplied principal resolver and evaluator.
	 * @param principalResolver trusted principal resolver
	 * @param evaluator annotation evaluator
	 */
	public AnnotationAuthorizationManager(MethodPrincipalResolver principalResolver,
			MethodAuthorizationEvaluator evaluator) {
		this.principalResolver = Objects.requireNonNull(principalResolver, "principalResolver must not be null");
		this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
	}

	@Override
	public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
			MethodInvocation invocation) {
		Objects.requireNonNull(invocation, "invocation must not be null");
		try {
			Authentication current = (authentication != null) ? authentication.get() : null;
			if (current == null || !current.isAuthenticated() || current instanceof AnonymousAuthenticationToken) {
				return DENY;
			}
			Optional<AuthenticationContext> principal = this.principalResolver.resolve(current);
			if (principal == null || principal.isEmpty()) {
				return DENY;
			}
			AuthorizationDecision decision = this.evaluator.evaluate(principal.get(), invocation);
			if (decision == null || !decision.isAllowed()) {
				return DENY;
			}
			return ALLOW;
		}
		catch (RuntimeException failure) {
			return DENY;
		}
	}

}
