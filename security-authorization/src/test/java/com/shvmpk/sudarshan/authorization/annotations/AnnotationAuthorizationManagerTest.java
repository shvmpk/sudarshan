package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the Spring Security method-security bridge delegates only for an
 * authenticated trusted principal and fails closed on every error path.
 */
class AnnotationAuthorizationManagerTest {

	private static final AuthenticationContext ALICE = AuthenticationContext.of("alice");

	private final MethodInvocation invocation = invocation();

	@Test
	void allowsOnlyAuthenticatedTrustedPrincipalWithAllowingDecision() {
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("alice", "secret");
		authentication.setAuthenticated(true);
		AnnotationAuthorizationManager manager = new AnnotationAuthorizationManager(
				candidate -> Optional.of(ALICE), (principal, candidate) -> AuthorizationDecision.allow("OK"));

		AuthorizationResult result = manager.authorize(() -> authentication, this.invocation);

		assertTrue(result.isGranted());
	}

	@Test
	void deniesMissingAnonymousAndUntrustedAuthentication() {
		AtomicInteger resolved = new AtomicInteger();
		AtomicInteger evaluated = new AtomicInteger();
		AnnotationAuthorizationManager manager = new AnnotationAuthorizationManager(candidate -> {
			resolved.incrementAndGet();
			return Optional.of(ALICE);
		}, (principal, candidate) -> {
			evaluated.incrementAndGet();
			return AuthorizationDecision.allow("OK");
		});

		assertFalse(manager.authorize(() -> null, this.invocation).isGranted());
		assertFalse(manager.authorize(null, this.invocation).isGranted());

		TestingAuthenticationToken unauthenticated = new TestingAuthenticationToken("alice", "secret");
		unauthenticated.setAuthenticated(false);
		assertFalse(manager.authorize(() -> unauthenticated, this.invocation).isGranted());

		AnonymousAuthenticationToken anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		assertFalse(manager.authorize(() -> anonymous, this.invocation).isGranted());

		assertFalse(manager.authorize(() -> {
			throw new IllegalStateException("authentication-secret-detail");
		}, this.invocation).isGranted());

		assertTrue(resolved.get() == 0);
		assertTrue(evaluated.get() == 0);
	}

	@Test
	void deniesOnPrincipalResolverOrEvaluatorFailuresAndNullResults() {
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("alice", "secret");
		authentication.setAuthenticated(true);
		Supplier<Authentication> supplier = () -> authentication;

		assertFalse(new AnnotationAuthorizationManager(candidate -> Optional.empty(),
				(principal, candidate) -> AuthorizationDecision.allow("OK"))
			.authorize(supplier, this.invocation).isGranted());
		assertFalse(new AnnotationAuthorizationManager(candidate -> null,
				(principal, candidate) -> AuthorizationDecision.allow("OK"))
			.authorize(supplier, this.invocation).isGranted());
		assertFalse(new AnnotationAuthorizationManager(candidate -> {
			throw new IllegalStateException("resolver-secret-detail");
		}, (principal, candidate) -> AuthorizationDecision.allow("OK"))
			.authorize(supplier, this.invocation).isGranted());

		assertFalse(new AnnotationAuthorizationManager(candidate -> Optional.of(ALICE),
				(principal, candidate) -> AuthorizationDecision.deny("DENIED"))
			.authorize(supplier, this.invocation).isGranted());
		assertFalse(new AnnotationAuthorizationManager(candidate -> Optional.of(ALICE),
				(principal, candidate) -> AuthorizationDecision.abstain("ABSTAINED"))
			.authorize(supplier, this.invocation).isGranted());
		assertFalse(new AnnotationAuthorizationManager(candidate -> Optional.of(ALICE),
				(principal, candidate) -> null)
			.authorize(supplier, this.invocation).isGranted());
		assertFalse(new AnnotationAuthorizationManager(candidate -> Optional.of(ALICE),
				(principal, candidate) -> {
					throw new IllegalStateException("evaluator-secret-detail");
				})
			.authorize(supplier, this.invocation).isGranted());
	}

	@Test
	void validatesConstructorAndInvocationArguments() {
		MethodPrincipalResolver principalResolver = candidate -> Optional.of(ALICE);
		MethodAuthorizationEvaluator evaluator = (principal, candidate) -> AuthorizationDecision.allow("OK");

		assertThrows(NullPointerException.class,
				() -> new AnnotationAuthorizationManager(null, evaluator));
		assertThrows(NullPointerException.class,
				() -> new AnnotationAuthorizationManager(principalResolver, null));
		assertThrows(NullPointerException.class,
				() -> new AnnotationAuthorizationManager(principalResolver, evaluator)
					.authorize(() -> null, null));
	}

	private static MethodInvocation invocation() {
		try {
			Method method = AnnotationAuthorizationManagerTest.class.getDeclaredMethod("invocation");
			return new MethodInvocation() {
				@Override
				public Method getMethod() {
					return method;
				}

				@Override
				public Object[] getArguments() {
					return new Object[0];
				}

				@Override
				public Object proceed() {
					return null;
				}

				@Override
				public Object getThis() {
					return null;
				}

				@Override
				public AccessibleObject getStaticPart() {
					return method;
				}
			};
		}
		catch (NoSuchMethodException failure) {
			throw new AssertionError(failure);
		}
	}

}
