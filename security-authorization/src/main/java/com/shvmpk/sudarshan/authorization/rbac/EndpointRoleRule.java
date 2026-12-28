package com.shvmpk.sudarshan.authorization.rbac;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Declarative endpoint role rule: an HTTP path pattern and optional HTTP methods
 * protected by one or more required roles.
 *
 * <p>
 * The route matcher itself is applied by the web auto-configuration; this model stays
 * web-framework-neutral so applications can declare rules as ordered beans without
 * hardcoded framework roles.
 * </p>
 */
public final class EndpointRoleRule {

	private static final Set<String> SUPPORTED_HTTP_METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
			"OPTIONS", "TRACE", "QUERY");

	private final String pathPattern;

	private final Set<String> httpMethods;

	private final Set<RoleRequirement> requiredRoles;

	private EndpointRoleRule(String pathPattern, Set<String> httpMethods, Set<RoleRequirement> requiredRoles) {
		this.pathPattern = validatePathPattern(pathPattern);
		this.httpMethods = Collections.unmodifiableSet(new LinkedHashSet<>(httpMethods));
		if (requiredRoles == null || requiredRoles.isEmpty()) {
			throw new IllegalArgumentException("requiredRoles must not be empty");
		}
		Set<RoleRequirement> roleCopy = new LinkedHashSet<>();
		for (RoleRequirement role : requiredRoles) {
			roleCopy.add(Objects.requireNonNull(role, "required role must not be null"));
		}
		this.requiredRoles = Collections.unmodifiableSet(roleCopy);
	}

	/**
	 * Creates a builder for a rule matching the path pattern on any HTTP method.
	 * @param pathPattern Ant-style path pattern starting with {@code /}
	 * @return rule builder
	 */
	public static Builder builder(String pathPattern) {
		return new Builder(pathPattern);
	}

	/**
	 * Creates a rule for the path pattern on any HTTP method.
	 * @param pathPattern Ant-style path pattern
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return endpoint role rule
	 */
	public static EndpointRoleRule of(String pathPattern, Collection<RoleRequirement> requiredRoles) {
		return builder(pathPattern).requiredRoles(requiredRoles).build();
	}

	/**
	 * Creates a rule for the path pattern on any HTTP method.
	 * @param pathPattern Ant-style path pattern
	 * @param requiredRoles required roles (all must be satisfied)
	 * @return endpoint role rule
	 */
	public static EndpointRoleRule of(String pathPattern, RoleRequirement... requiredRoles) {
		Objects.requireNonNull(requiredRoles, "requiredRoles must not be null");
		return of(pathPattern, java.util.Arrays.asList(requiredRoles));
	}

	public String pathPattern() {
		return pathPattern;
	}

	public Set<String> httpMethods() {
		return httpMethods;
	}

	public Set<RoleRequirement> requiredRoles() {
		return requiredRoles;
	}

	private static String validatePathPattern(String path) {
		String value = ImmutableData.requireText(path, "pathPattern", 2048);
		if (!value.startsWith("/")) {
			throw new IllegalArgumentException("pathPattern must start with /");
		}
		if (value.indexOf('?') >= 0 || value.indexOf('#') >= 0 || value.indexOf('\\') >= 0 || value.contains("//")) {
			throw new IllegalArgumentException("pathPattern contains unsupported characters");
		}
		for (int index = 0; index < value.length(); index++) {
			if (Character.isWhitespace(value.charAt(index))) {
				throw new IllegalArgumentException("pathPattern must not contain whitespace");
			}
		}
		for (String segment : value.split("/")) {
			if ("..".equals(segment)) {
				throw new IllegalArgumentException("pathPattern must not contain path traversal segments");
			}
		}
		return value;
	}

	private static String normalizeMethod(String method) {
		Objects.requireNonNull(method, "method must not be null");
		String normalized = ImmutableData.requireToken(method.trim().toUpperCase(Locale.ROOT), "HTTP method", 16);
		if (!SUPPORTED_HTTP_METHODS.contains(normalized)) {
			throw new IllegalArgumentException("unsupported HTTP method");
		}
		return normalized;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof EndpointRoleRule that)) {
			return false;
		}
		return pathPattern.equals(that.pathPattern) && httpMethods.equals(that.httpMethods)
				&& requiredRoles.equals(that.requiredRoles);
	}

	@Override
	public int hashCode() {
		return Objects.hash(pathPattern, httpMethods, requiredRoles);
	}

	@Override
	public String toString() {
		return "EndpointRoleRule[pathPattern=" + pathPattern + ", httpMethods=" + httpMethods + ", requiredRoles="
				+ requiredRoles.size() + "]";
	}

	/**
	 * Builder for {@link EndpointRoleRule}.
	 */
	public static final class Builder {

		private final String pathPattern;

		private final Set<String> httpMethods = new LinkedHashSet<>();

		private final Set<RoleRequirement> requiredRoles = new LinkedHashSet<>();

		private Builder(String pathPattern) {
			this.pathPattern = pathPattern;
		}

		/**
		 * Restricts the rule to an HTTP method.
		 * @param method HTTP method name
		 * @return this builder
		 */
		public Builder method(String method) {
			this.httpMethods.add(normalizeMethod(method));
			return this;
		}

		/**
		 * Restricts the rule to the supplied HTTP methods.
		 * @param methods HTTP method names
		 * @return this builder
		 */
		public Builder methods(Collection<String> methods) {
			Objects.requireNonNull(methods, "methods must not be null");
			for (String method : methods) {
				method(method);
			}
			return this;
		}

		/**
		 * Adds a required role.
		 * @param role required role
		 * @return this builder
		 */
		public Builder requiredRole(RoleRequirement role) {
			this.requiredRoles.add(Objects.requireNonNull(role, "required role must not be null"));
			return this;
		}

		/**
		 * Sets the required roles, replacing previously added roles.
		 * @param roles required roles
		 * @return this builder
		 */
		public Builder requiredRoles(Collection<RoleRequirement> roles) {
			Objects.requireNonNull(roles, "roles must not be null");
			this.requiredRoles.clear();
			for (RoleRequirement role : roles) {
				this.requiredRoles.add(Objects.requireNonNull(role, "required role must not be null"));
			}
			return this;
		}

		/**
		 * Builds the immutable rule.
		 * @return endpoint role rule
		 */
		public EndpointRoleRule build() {
			return new EndpointRoleRule(this.pathPattern, this.httpMethods, this.requiredRoles);
		}

	}

}
