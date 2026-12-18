package com.shvmpk.sudarshan.core.context;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable identity information established by the framework after a trusted
 * authentication has succeeded.
 *
 * <p>This context represents an authenticated principal only. Anonymous
 * requests are not represented as an authenticated context and remain denied
 * by default.</p>
 */
public final class AuthenticationContext {

	private final String subject;
	private final Optional<String> issuer;
	private final Optional<String> clientId;
	private final Set<String> roles;
	private final Set<String> groups;
	private final Map<String, Object> attributes;

	private AuthenticationContext(Builder builder) {
		this.subject = ImmutableData.requireText(builder.subject, "subject", 512);
		this.issuer = ImmutableData.optionalText(builder.issuer, "issuer", 2048);
		this.clientId = ImmutableData.optionalText(builder.clientId, "clientId", 512);
		this.roles = ImmutableData.freezeStringSet(builder.roles, "roles", 512);
		this.groups = ImmutableData.freezeStringSet(builder.groups, "groups", 512);
		this.attributes = ImmutableData.freezeStringMap(builder.attributes, "attributes", 256);
	}

	public static Builder builder(String subject) {
		return new Builder(subject);
	}

	public static AuthenticationContext of(String subject) {
		return builder(subject).build();
	}

	public String subject() {
		return subject;
	}

	public Optional<String> issuer() {
		return issuer;
	}

	public Optional<String> clientId() {
		return clientId;
	}

	public Set<String> roles() {
		return roles;
	}

	public Set<String> groups() {
		return groups;
	}

	public Map<String, Object> attributes() {
		return attributes;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AuthenticationContext that)) {
			return false;
		}
		return subject.equals(that.subject)
				&& issuer.equals(that.issuer)
				&& clientId.equals(that.clientId)
				&& roles.equals(that.roles)
				&& groups.equals(that.groups)
				&& attributes.equals(that.attributes);
	}

	@Override
	public int hashCode() {
		return Objects.hash(subject, issuer, clientId, roles, groups, attributes);
	}

	@Override
	public String toString() {
		return "AuthenticationContext[subject=<redacted>, issuer=" + issuer.orElse("none")
				+ ", clientId=" + clientId.orElse("none")
				+ ", roles=" + roles.size()
				+ ", groups=" + groups.size()
				+ ", attributes=" + attributes.size() + "]";
	}

	public static final class Builder {

		private final String subject;
		private String issuer;
		private String clientId;
		private final Set<String> roles = new LinkedHashSet<>();
		private final Set<String> groups = new LinkedHashSet<>();
		private final Map<String, Object> attributes = new LinkedHashMap<>();

		private Builder(String subject) {
			this.subject = subject;
		}

		public Builder issuer(String issuer) {
			this.issuer = issuer;
			return this;
		}

		public Builder clientId(String clientId) {
			this.clientId = clientId;
			return this;
		}

		public Builder roles(Collection<String> roles) {
			Objects.requireNonNull(roles, "roles must not be null");
			this.roles.clear();
			this.roles.addAll(roles);
			return this;
		}

		public Builder role(String role) {
			this.roles.add(Objects.requireNonNull(role, "role must not be null"));
			return this;
		}

		public Builder groups(Collection<String> groups) {
			Objects.requireNonNull(groups, "groups must not be null");
			this.groups.clear();
			this.groups.addAll(groups);
			return this;
		}

		public Builder group(String group) {
			this.groups.add(Objects.requireNonNull(group, "group must not be null"));
			return this;
		}

		public Builder attributes(Map<String, ?> attributes) {
			Objects.requireNonNull(attributes, "attributes must not be null");
			this.attributes.clear();
			this.attributes.putAll(attributes);
			return this;
		}

		public Builder attribute(String name, Object value) {
			this.attributes.put(Objects.requireNonNull(name, "attribute name must not be null"),
					Objects.requireNonNull(value, "attribute value must not be null"));
			return this;
		}

		public AuthenticationContext build() {
			return new AuthenticationContext(this);
		}
	}
}
