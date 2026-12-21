package com.shvmpk.sudarshan.authorization.permissions;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Immutable snapshot of application-defined permission definitions.
 *
 * <p>Every registry mutation publishes a new snapshot with an incremented
 * revision. Effective definition scoping and resource/action resolutions are
 * cached per snapshot, so a definition change can never reuse stale derived
 * results. Within a snapshot, at most one definition may exist for the same
 * permission and scope.</p>
 */
public final class PermissionSnapshot {

	private static final int MAX_CACHE_ENTRIES = 1024;

	private final long revision;

	private final Set<PermissionDefinition> definitions;

	private final ConcurrentMap<ScopeKey, Map<Permission, PermissionDefinition>> effectiveDefinitionsCache = new ConcurrentHashMap<>();

	private final ConcurrentMap<ResolutionKey, Set<Permission>> resolutionsCache = new ConcurrentHashMap<>();

	/**
	 * Creates an immutable snapshot.
	 * @param revision monotonically increasing revision
	 * @param definitions permission definitions
	 */
	public PermissionSnapshot(long revision, Collection<PermissionDefinition> definitions) {
		if (revision < 0) {
			throw new IllegalArgumentException("revision must not be negative");
		}
		this.revision = revision;
		this.definitions = freezeDefinitions(definitions);
	}

	/**
	 * Creates an empty snapshot.
	 * @param revision revision
	 * @return empty snapshot
	 */
	public static PermissionSnapshot empty(long revision) {
		return new PermissionSnapshot(revision, Set.of());
	}

	public long revision() {
		return revision;
	}

	public Set<PermissionDefinition> definitions() {
		return definitions;
	}

	/**
	 * Returns the effective definitions for the request scope after applying
	 * scope override precedence.
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return immutable effective definitions keyed by permission
	 */
	public Map<Permission, PermissionDefinition> effectiveDefinitions(Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Objects.requireNonNull(requestApplicationId, "requestApplicationId must not be null");
		ScopeKey key = new ScopeKey(requestTenant, requestApplicationId);
		if (this.effectiveDefinitionsCache.size() >= MAX_CACHE_ENTRIES) {
			this.effectiveDefinitionsCache.clear();
		}
		return this.effectiveDefinitionsCache.computeIfAbsent(key,
				(ignored) -> resolveEffectiveDefinitions(requestTenant, requestApplicationId));
	}

	/**
	 * Returns whether a permission is defined for the request scope.
	 * @param permission permission identifier
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return true when an active effective definition exists
	 */
	public boolean isKnown(Permission permission, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Objects.requireNonNull(permission, "permission must not be null");
		return effectiveDefinitions(requestTenant, requestApplicationId).containsKey(permission);
	}

	/**
	 * Returns whether a permission is defined and applies to the requested
	 * resource and action in the request scope.
	 * @param permission permission identifier
	 * @param resource requested resource
	 * @param action requested action
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return true when a matching effective definition exists
	 */
	public boolean isApplicable(Permission permission, Resource resource, Action action,
			Optional<TenantContext> requestTenant, Optional<String> requestApplicationId) {
		Objects.requireNonNull(permission, "permission must not be null");
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		PermissionDefinition definition = effectiveDefinitions(requestTenant, requestApplicationId).get(permission);
		return definition != null && definition.matches(resource, action);
	}

	/**
	 * Resolves the effective permissions mapped to the requested resource and
	 * action for the request scope.
	 * @param resource requested resource
	 * @param action requested action
	 * @param requestTenant optional request tenant
	 * @param requestApplicationId optional request application identifier
	 * @return immutable resolved permissions (may be empty)
	 */
	public Set<Permission> resolve(Resource resource, Action action, Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Objects.requireNonNull(resource, "resource must not be null");
		Objects.requireNonNull(action, "action must not be null");
		Objects.requireNonNull(requestTenant, "requestTenant must not be null");
		Objects.requireNonNull(requestApplicationId, "requestApplicationId must not be null");
		ResolutionKey key = new ResolutionKey(resource, action, requestTenant, requestApplicationId);
		if (this.resolutionsCache.size() >= MAX_CACHE_ENTRIES) {
			this.resolutionsCache.clear();
		}
		return this.resolutionsCache.computeIfAbsent(key,
				(ignored) -> resolvePermissions(resource, action, requestTenant, requestApplicationId));
	}

	private Map<Permission, PermissionDefinition> resolveEffectiveDefinitions(Optional<TenantContext> requestTenant,
			Optional<String> requestApplicationId) {
		Map<Permission, PermissionDefinition> effective = new LinkedHashMap<>();
		for (PermissionDefinition definition : this.definitions) {
			if (!definition.isActiveFor(requestTenant, requestApplicationId)) {
				continue;
			}
			PermissionDefinition current = effective.get(definition.permission());
			if (current == null || definition.scopeRank() > current.scopeRank()) {
				effective.put(definition.permission(), definition);
			}
		}
		return Collections.unmodifiableMap(new LinkedHashMap<>(effective));
	}

	private Set<Permission> resolvePermissions(Resource resource, Action action,
			Optional<TenantContext> requestTenant, Optional<String> requestApplicationId) {
		Set<Permission> resolved = new LinkedHashSet<>();
		for (PermissionDefinition definition : effectiveDefinitions(requestTenant, requestApplicationId).values()) {
			if (definition.matches(resource, action)) {
				resolved.add(definition.permission());
			}
		}
		return Collections.unmodifiableSet(new LinkedHashSet<>(resolved));
	}

	private static Set<PermissionDefinition> freezeDefinitions(Collection<PermissionDefinition> definitions) {
		Objects.requireNonNull(definitions, "definitions must not be null");
		Set<PermissionDefinition> copy = new LinkedHashSet<>();
		Set<DefinitionKey> keys = new LinkedHashSet<>();
		for (PermissionDefinition definition : definitions) {
			Objects.requireNonNull(definition, "definition element must not be null");
			DefinitionKey key = DefinitionKey.of(definition);
			if (!keys.add(key)) {
				throw new IllegalArgumentException(
						"duplicate permission definition for the same permission and scope");
			}
			copy.add(definition);
		}
		return Collections.unmodifiableSet(copy);
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof PermissionSnapshot that)) {
			return false;
		}
		return revision == that.revision && definitions.equals(that.definitions);
	}

	@Override
	public int hashCode() {
		return Objects.hash(revision, definitions);
	}

	@Override
	public String toString() {
		return "PermissionSnapshot[revision=" + revision + ", definitions=" + definitions.size() + "]";
	}

	private record ScopeKey(Optional<TenantContext> tenant, Optional<String> applicationId) {
	}

	private record ResolutionKey(Resource resource, Action action, Optional<TenantContext> tenant,
			Optional<String> applicationId) {
	}

	private record DefinitionKey(Permission permission, Optional<TenantContext> tenant,
			Optional<String> applicationId) {

		static DefinitionKey of(PermissionDefinition definition) {
			return new DefinitionKey(definition.permission(), definition.tenant(), definition.applicationId());
		}

	}

}
