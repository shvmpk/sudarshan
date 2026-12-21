package com.shvmpk.sudarshan.authorization.permissions;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Thread-safe in-memory {@link PermissionRegistry} that publishes immutable
 * snapshots atomically.
 */
public final class DefaultPermissionRegistry implements PermissionRegistry {

	private final Object mutationLock = new Object();

	private volatile PermissionSnapshot snapshot = PermissionSnapshot.empty(0);

	@Override
	public long revision() {
		return this.snapshot.revision();
	}

	@Override
	public PermissionSnapshot snapshot() {
		return this.snapshot;
	}

	@Override
	public void define(PermissionDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		synchronized (this.mutationLock) {
			PermissionSnapshot current = this.snapshot;
			if (current.definitions().contains(definition)) {
				return;
			}
			Set<PermissionDefinition> updated = new LinkedHashSet<>();
			for (PermissionDefinition existing : current.definitions()) {
				if (!sameScope(existing, definition)) {
					updated.add(existing);
				}
			}
			updated.add(definition);
			this.snapshot = new PermissionSnapshot(current.revision() + 1, updated);
		}
	}

	@Override
	public boolean remove(PermissionDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		synchronized (this.mutationLock) {
			PermissionSnapshot current = this.snapshot;
			if (!current.definitions().contains(definition)) {
				return false;
			}
			Set<PermissionDefinition> updated = new LinkedHashSet<>(current.definitions());
			updated.remove(definition);
			this.snapshot = new PermissionSnapshot(current.revision() + 1, updated);
			return true;
		}
	}

	@Override
	public void replaceDefinitions(Collection<PermissionDefinition> definitions) {
		Objects.requireNonNull(definitions, "definitions must not be null");
		Set<PermissionDefinition> copy = new LinkedHashSet<>();
		for (PermissionDefinition definition : definitions) {
			copy.add(Objects.requireNonNull(definition, "definition element must not be null"));
		}
		synchronized (this.mutationLock) {
			PermissionSnapshot current = this.snapshot;
			this.snapshot = new PermissionSnapshot(current.revision() + 1, copy);
		}
	}

	private static boolean sameScope(PermissionDefinition left, PermissionDefinition right) {
		return left.permission().equals(right.permission()) && left.tenant().equals(right.tenant())
				&& left.applicationId().equals(right.applicationId());
	}

	/**
	 * Creates a registry initialized with the supplied definitions.
	 * @param definitions permission definitions
	 * @return initialized registry
	 */
	public static DefaultPermissionRegistry withDefinitions(Collection<PermissionDefinition> definitions) {
		DefaultPermissionRegistry registry = new DefaultPermissionRegistry();
		registry.replaceDefinitions(definitions);
		return registry;
	}

}
