package com.shvmpk.sudarshan.core.authorization;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable input to centralized authorization evaluation.
 *
 * <p>Attributes are framework-internal request context (for example resource
 * facts or environment facts). They must be derived from trusted framework or
 * application data and must not be populated directly from untrusted client
 * input without validation.</p>
 */
public final class AuthorizationRequest {

	private final AuthenticationContext principal;
	private final Resource resource;
	private final Action action;
	private final Optional<TenantContext> tenant;
	private final Optional<String> applicationId;
	private final Optional<CorrelationId> correlationId;
	private final Set<Permission> requiredPermissions;
	private final Map<String, Object> attributes;

	private AuthorizationRequest(Builder builder) {
		this.principal = Objects.requireNonNull(builder.principal, "principal must not be null");
		this.resource = Objects.requireNonNull(builder.resource, "resource must not be null");
		this.action = Objects.requireNonNull(builder.action, "action must not be null");
		this.tenant = Optional.ofNullable(builder.tenant);
		this.applicationId = ImmutableData.optionalText(builder.applicationId, "applicationId", 255);
		this.correlationId = Optional.ofNullable(builder.correlationId);
		this.requiredPermissions = ImmutableData.freezeSet(builder.requiredPermissions, "requiredPermissions");
		this.attributes = ImmutableData.freezeStringMap(builder.attributes, "attributes", 256);
	}

	public static Builder builder(AuthenticationContext principal, Resource resource, Action action) {
		return new Builder(principal, resource, action);
	}

	public static AuthorizationRequest of(AuthenticationContext principal, Resource resource, Action action) {
		return builder(principal, resource, action).build();
	}

	public AuthenticationContext principal() {
		return principal;
	}

	public Resource resource() {
		return resource;
	}

	public Action action() {
		return action;
	}

	public Optional<TenantContext> tenant() {
		return tenant;
	}

	public Optional<String> applicationId() {
		return applicationId;
	}

	public Optional<CorrelationId> correlationId() {
		return correlationId;
	}

	public Set<Permission> requiredPermissions() {
		return requiredPermissions;
	}

	public Map<String, Object> attributes() {
		return attributes;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AuthorizationRequest that)) {
			return false;
		}
		return principal.equals(that.principal)
				&& resource.equals(that.resource)
				&& action.equals(that.action)
				&& tenant.equals(that.tenant)
				&& applicationId.equals(that.applicationId)
				&& correlationId.equals(that.correlationId)
				&& requiredPermissions.equals(that.requiredPermissions)
				&& attributes.equals(that.attributes);
	}

	@Override
	public int hashCode() {
		return Objects.hash(principal, resource, action, tenant, applicationId, correlationId, requiredPermissions,
				attributes);
	}

	@Override
	public String toString() {
		return "AuthorizationRequest[principal=" + principal
				+ ", resource=" + resource
				+ ", action=" + action
				+ ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none")
				+ ", applicationId=" + applicationId.orElse("none")
				+ ", correlationId=" + correlationId.map(CorrelationId::value).orElse("none")
				+ ", requiredPermissions=" + requiredPermissions.size()
				+ ", attributes=" + attributes.size() + "]";
	}

	public static final class Builder {

		private final AuthenticationContext principal;
		private final Resource resource;
		private final Action action;
		private TenantContext tenant;
		private String applicationId;
		private CorrelationId correlationId;
		private final Set<Permission> requiredPermissions = new LinkedHashSet<>();
		private final Map<String, Object> attributes = new LinkedHashMap<>();

		private Builder(AuthenticationContext principal, Resource resource, Action action) {
			this.principal = Objects.requireNonNull(principal, "principal must not be null");
			this.resource = Objects.requireNonNull(resource, "resource must not be null");
			this.action = Objects.requireNonNull(action, "action must not be null");
		}

		public Builder tenant(TenantContext tenant) {
			this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
			return this;
		}

		public Builder applicationId(String applicationId) {
			this.applicationId = applicationId;
			return this;
		}

		public Builder correlationId(CorrelationId correlationId) {
			this.correlationId = Objects.requireNonNull(correlationId, "correlationId must not be null");
			return this;
		}

		public Builder requiredPermissions(Collection<Permission> requiredPermissions) {
			Objects.requireNonNull(requiredPermissions, "requiredPermissions must not be null");
			this.requiredPermissions.clear();
			this.requiredPermissions.addAll(requiredPermissions);
			return this;
		}

		public Builder requiredPermission(Permission requiredPermission) {
			this.requiredPermissions.add(Objects.requireNonNull(requiredPermission,
					"requiredPermission must not be null"));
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

		public AuthorizationRequest build() {
			return new AuthorizationRequest(this);
		}
	}
}
