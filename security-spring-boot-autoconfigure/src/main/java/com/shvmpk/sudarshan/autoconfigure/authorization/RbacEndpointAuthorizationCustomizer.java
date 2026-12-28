package com.shvmpk.sudarshan.autoconfigure.authorization;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.web.AuthorizeHttpRequestsCustomizer;
import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;
import com.shvmpk.sudarshan.authorization.rbac.EndpointRoleRule;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;

import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Applies declared {@link EndpointRoleRule} instances to the framework's deny-by-default
 * security filter chain through the {@link AuthorizeHttpRequestsCustomizer} extension
 * point.
 *
 * <p>
 * Each rule delegates to the central authorization coordinator with trusted role grants
 * extracted from the authenticated framework token. Unknown principals, unauthenticated
 * requests, missing roles, and evaluation failures deny closed. Rules are applied in
 * Spring bean order and never replace the final {@code anyRequest().authenticated()}
 * catch-all.
 * </p>
 */
public final class RbacEndpointAuthorizationCustomizer implements AuthorizeHttpRequestsCustomizer, Ordered {

	private final AuthorizationCoordinator coordinator;

	private final KeycloakRoleGrantExtractor roleGrantExtractor;

	private final List<EndpointRoleRule> rules;

	private final TenantContextAccessor tenantContextAccessor;

	public RbacEndpointAuthorizationCustomizer(AuthorizationCoordinator coordinator,
			KeycloakRoleGrantExtractor roleGrantExtractor, Collection<EndpointRoleRule> rules) {
		this(coordinator, roleGrantExtractor, rules, null);
	}

	public RbacEndpointAuthorizationCustomizer(AuthorizationCoordinator coordinator,
			KeycloakRoleGrantExtractor roleGrantExtractor, Collection<EndpointRoleRule> rules,
			TenantContextAccessor tenantContextAccessor) {
		this.coordinator = Objects.requireNonNull(coordinator, "coordinator must not be null");
		this.roleGrantExtractor = Objects.requireNonNull(roleGrantExtractor, "roleGrantExtractor must not be null");
		Objects.requireNonNull(rules, "rules must not be null");
		List<EndpointRoleRule> copy = new ArrayList<>(rules.size());
		for (EndpointRoleRule rule : rules) {
			copy.add(Objects.requireNonNull(rule, "rule must not be null"));
		}
		this.rules = List.copyOf(copy);
		this.tenantContextAccessor = tenantContextAccessor;
	}

	@Override
	public int getOrder() {
		return 0;
	}

	@Override
	public void customize(
			AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry registry) {
		Objects.requireNonNull(registry, "registry must not be null");
		for (EndpointRoleRule rule : this.rules) {
			AuthorizationManager<RequestAuthorizationContext> manager = createManager(rule);
			if (rule.httpMethods().isEmpty()) {
				registry.requestMatchers(rule.pathPattern()).access(manager);
			}
			else {
				for (String method : rule.httpMethods()) {
					registry.requestMatchers(HttpMethod.valueOf(method), rule.pathPattern()).access(manager);
				}
			}
		}
	}

	private AuthorizationManager<RequestAuthorizationContext> createManager(EndpointRoleRule rule) {
		return (authenticationSupplier, context) -> {
			try {
				Authentication authentication = authenticationSupplier.get();
				if (authentication == null || !authentication.isAuthenticated()
						|| authentication instanceof AnonymousAuthenticationToken
						|| !(authentication instanceof SudarshanJwtAuthenticationToken token)) {
					return new org.springframework.security.authorization.AuthorizationDecision(false);
				}
				AuthenticationContext principal = token.authenticationContext();
				Set<RoleGrant> grants = this.roleGrantExtractor.resolve(principal, token.getToken());
				AuthorizationRequest.Builder builder = AuthorizationRequest.builder(principal,
						Resource.of("http-endpoint"), Action.of(context.getRequest().getMethod()));
				if (this.tenantContextAccessor != null) {
					this.tenantContextAccessor.current().ifPresent(builder::tenant);
				}
				RbacAuthorizationAttributes.roleGrants(builder, grants);
				RbacAuthorizationAttributes.requiredRoles(builder, rule.requiredRoles());
				AuthorizationDecision decision = this.coordinator.authorize(builder.build());
				return new org.springframework.security.authorization.AuthorizationDecision(
						decision != null && decision.isAllowed());
			}
			catch (RuntimeException failure) {
				return new org.springframework.security.authorization.AuthorizationDecision(false);
			}
		};
	}

}
