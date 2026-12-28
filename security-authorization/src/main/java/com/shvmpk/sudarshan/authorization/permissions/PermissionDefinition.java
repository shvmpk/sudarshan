package com.shvmpk.sudarshan.authorization.permissions;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable application-defined permission definition mapping a permission identifier to
 * a resource and action, optionally scoped to a tenant and/or application.
 *
 * <p>
 * The framework hardcodes no resource, action, permission, tenant, or application
 * identifiers. A definition without tenant or application scope applies globally; a
 * scoped definition applies only when the request carries the matching tenant or
 * application. More specific definitions override less specific definitions for the same
 * permission; the precedence order is tenant plus application, application, tenant, then
 * global.
 * </p>
 */
public final class PermissionDefinition {

	private final Permission permission;

	private final Resource resource;

	private final Action action;

	private final Optional<TenantContext> tenant;

	private final Optional<String> applicationId;

	private PermissionDefinition(Permission permission, Resource resource, Action action, TenantContext tenant,
			String applicationId) {
		this.permission = Objects.requireNonNull(permission, "permission must not be null");
		this.resource = Objects.requireNonNull(resource, "resource must not be null");
		this.action = Objects.requireNonNull(action, "action must not be null");
		this.tenant = Optional.ofNullable(tenant);
		this.applicationId = Optional.ofNullable(applicationId)
			.map((value) -> ImmutableData.requireText(value, "applicationId", 255));
	}

	/**
	 * Creates a global permission definition for a resource and action.
	 * @param permission application-defined permission
	 * @param resource resource this permission applies to
	 * @param action action this permission authorizes
	 * @return permission definition
	 */
	public static PermissionDefinition of(Permission permission, Resource resource, Action action) {
		return new PermissionDefinition(permission, resource, action, null, null);
	}

	/**
	 * Creates a global permission definition from resource and action names.
	 * @param permission application-defined permission
	 * @param resourceType resource type or name
	 * @param action action name
	 * @return permission definition
	 */
	public static PermissionDefinition of(Permission permission, String resourceType, String action) {
		Objects.requireNonNull(permission, "permission must not be null");
		Objects.requireNonNull(resourceType, "resourceType must not be null");
		Objects.requireNonNull(action, "action must not be null");
		return of(permission, Resource.of(resourceType), Action.of(action));
	}

	/**
	 * Returns a copy of this definition restricted to the supplied tenant.
	 * @param tenant tenant scope
	 * @return tenant-scoped permission definition
	 */
	public PermissionDefinition atTenant(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		return new PermissionDefinition(this.permission, this.resource, this.action, tenant,
				this.applicationId.orElse(null));
	}

	/**
	 * Returns a copy of this definition restricted to the supplied application
	 * identifier.
	 * @param applicationId application scope
	 * @return application-scoped permission definition
	 */
	public PermissionDefinition forApplication(String applicationId) {
		Objects.requireNonNull(applicationId, "applicationId must not be null");
		return new PermissionDefinition(this.permission, this.resource, this.action, this.tenant.orElse(null),
				applicationId);
	}

	public Permission permission() {
		return permission;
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

	/**
	 * Returns whether this definition matches the requested resource type, optional
	 * resource instance identifier, and action.
	 * @param requestedResource requested resource
	 * @param requestedAction requested action
	 * @return true when the resource and action match
	 */
	public boolean matches(Resource requestedResource, Action requestedAction) {
		Objects.requireNonNull(requestedResource, "requestedResource must not be null");
		Objects.requireNonNull(requestedAction, "requestedAction must not be null");
		if (!this.resource.type().equals(requestedResource.type())) {
			return false;
		}
		if (this.resource.id().isPresent() && !this.resource.id().equals(requestedResource.id())) {
			return false;
		}
		return this.action.equals(requestedAction);
	}

	/**
	 * Returns whether this definition is active for the request scope.
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return true when global or matching both supplied scopes
	 */
	public boolean isActiveFor(Optional<TenantContext> requestTenant, Optional<String> requestApplicationId) {
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Objects.requireNonNull(requestApplicationId, "requestApplicationId must not be null");
		return tenantActive(this.tenant, requestTenant) && applicationActive(this.applicationId, requestApplicationId);
	}

	/**
	 * Returns the scope specificity rank used for override precedence.
	 * @return global 0, tenant 1, application 2, tenant plus application 3
	 */
	public int scopeRank() {
		int rank = 0;
		if (this.tenant.isPresent()) {
			rank += 1;
		}
		if (this.applicationId.isPresent()) {
			rank += 2;
		}
		return rank;
	}

	static boolean tenantActive(Optional<TenantContext> scopedTenant, Optional<TenantContext> requestTenant) {
		return scopedTenant.isEmpty() || (requestTenant.isPresent() && scopedTenant.get().equals(requestTenant.get()));
	}

	static boolean applicationActive(Optional<String> scopedApplicationId, Optional<String> requestApplicationId) {
		return scopedApplicationId.isEmpty()
				|| (requestApplicationId.isPresent() && scopedApplicationId.get().equals(requestApplicationId.get()));
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof PermissionDefinition that)) {
			return false;
		}
		return permission.equals(that.permission) && resource.equals(that.resource) && action.equals(that.action)
				&& tenant.equals(that.tenant) && applicationId.equals(that.applicationId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(permission, resource, action, tenant, applicationId);
	}

	@Override
	public String toString() {
		return "PermissionDefinition[permission=" + permission + ", resource=" + resource + ", action=" + action
				+ ", tenant=" + tenant.map(TenantContext::tenantId).orElse("none") + ", applicationId="
				+ applicationId.orElse("none") + "]";
	}

}
