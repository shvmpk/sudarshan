package com.shvmpk.sudarshan.authorization.groups;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Declarative endpoint group rule: an HTTP path pattern and optional HTTP methods
 * protected by one or more required groups.
 *
 * <p>
 * The route matcher itself is applied by the web auto-configuration; this model stays
 * web-framework-neutral so applications can declare rules as ordered beans without
 * hardcoded framework groups.
 * </p>
 */
public final class EndpointGroupRule {

	private static final Set<String> SUPPORTED_HTTP_METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
			"OPTIONS", "TRACE", "QUERY");

	private final String pathPattern;

	private final Set<String> httpMethods;

	private final Set<GroupRequirement> requiredGroups;

	private EndpointGroupRule(String pathPattern, Set<String> httpMethods, Set<GroupRequirement> requiredGroups) {
		this.pathPattern = validatePathPattern(pathPattern);
		this.httpMethods = Collections.unmodifiableSet(new LinkedHashSet<>(httpMethods));
		if (requiredGroups == null || requiredGroups.isEmpty()) {
			throw new IllegalArgumentException("requiredGroups must not be empty");
		}
		Set<GroupRequirement> groupCopy = new LinkedHashSet<>();
		for (GroupRequirement group : requiredGroups) {
			groupCopy.add(Objects.requireNonNull(group, "required group must not be null"));
		}
		this.requiredGroups = Collections.unmodifiableSet(groupCopy);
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
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return endpoint group rule
	 */
	public static EndpointGroupRule of(String pathPattern, Collection<GroupRequirement> requiredGroups) {
		return builder(pathPattern).requiredGroups(requiredGroups).build();
	}

	/**
	 * Creates a rule for the path pattern on any HTTP method.
	 * @param pathPattern Ant-style path pattern
	 * @param requiredGroups required groups (all must be satisfied)
	 * @return endpoint group rule
	 */
	public static EndpointGroupRule of(String pathPattern, GroupRequirement... requiredGroups) {
		Objects.requireNonNull(requiredGroups, "requiredGroups must not be null");
		return of(pathPattern, java.util.Arrays.asList(requiredGroups));
	}

	public String pathPattern() {
		return pathPattern;
	}

	public Set<String> httpMethods() {
		return httpMethods;
	}

	public Set<GroupRequirement> requiredGroups() {
		return requiredGroups;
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
		if (!(other instanceof EndpointGroupRule that)) {
			return false;
		}
		return pathPattern.equals(that.pathPattern) && httpMethods.equals(that.httpMethods)
				&& requiredGroups.equals(that.requiredGroups);
	}

	@Override
	public int hashCode() {
		return Objects.hash(pathPattern, httpMethods, requiredGroups);
	}

	@Override
	public String toString() {
		return "EndpointGroupRule[pathPattern=" + pathPattern + ", httpMethods=" + httpMethods + ", requiredGroups="
				+ requiredGroups.size() + "]";
	}

	/**
	 * Builder for {@link EndpointGroupRule}.
	 */
	public static final class Builder {

		private final String pathPattern;

		private final Set<String> httpMethods = new LinkedHashSet<>();

		private final Set<GroupRequirement> requiredGroups = new LinkedHashSet<>();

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
		 * Adds a required group.
		 * @param group required group
		 * @return this builder
		 */
		public Builder requiredGroup(GroupRequirement group) {
			this.requiredGroups.add(Objects.requireNonNull(group, "required group must not be null"));
			return this;
		}

		/**
		 * Sets the required groups, replacing previously added groups.
		 * @param groups required groups
		 * @return this builder
		 */
		public Builder requiredGroups(Collection<GroupRequirement> groups) {
			Objects.requireNonNull(groups, "groups must not be null");
			this.requiredGroups.clear();
			for (GroupRequirement group : groups) {
				this.requiredGroups.add(Objects.requireNonNull(group, "required group must not be null"));
			}
			return this;
		}

		/**
		 * Builds the immutable rule.
		 * @return endpoint group rule
		 */
		public EndpointGroupRule build() {
			return new EndpointGroupRule(this.pathPattern, this.httpMethods, this.requiredGroups);
		}

	}

}
