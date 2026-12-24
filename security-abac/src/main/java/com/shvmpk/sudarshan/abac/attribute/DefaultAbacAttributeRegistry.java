package com.shvmpk.sudarshan.abac.attribute;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Thread-safe in-memory {@link AbacAttributeRegistry} that publishes immutable
 * snapshots atomically.
 *
 * <p>The default constructor pre-registers the generic
 * {@link AbacBuiltInAttributes} definitions. Use {@link #empty()} for a
 * registry with no definitions, or {@link #withDefinitions(Collection)} to
 * replace the defaults entirely.</p>
 */
public final class DefaultAbacAttributeRegistry implements AbacAttributeRegistry {

	private final Object mutationLock = new Object();

	private volatile AbacAttributeSnapshot snapshot;

	/**
	 * Creates a registry pre-registered with the generic built-in attribute
	 * definitions.
	 */
	public DefaultAbacAttributeRegistry() {
		Map<String, AbacAttributeDefinition> builtIns = new LinkedHashMap<>();
		for (AbacAttributeDefinition definition : AbacBuiltInAttributes.definitions()) {
			builtIns.put(definition.name(), definition);
		}
		this.snapshot = new AbacAttributeSnapshot(1, builtIns);
	}

	private DefaultAbacAttributeRegistry(boolean empty) {
		this.snapshot = AbacAttributeSnapshot.empty(0);
	}

	@Override
	public long revision() {
		return this.snapshot.revision();
	}

	@Override
	public AbacAttributeSnapshot snapshot() {
		return this.snapshot;
	}

	@Override
	public void register(AbacAttributeDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		synchronized (this.mutationLock) {
			AbacAttributeSnapshot current = this.snapshot;
			AbacAttributeDefinition existing = current.definitions().get(definition.name());
			if (definition.equals(existing)) {
				return;
			}
			Map<String, AbacAttributeDefinition> updated = new LinkedHashMap<>(current.definitions());
			updated.put(definition.name(), definition);
			this.snapshot = new AbacAttributeSnapshot(current.revision() + 1, updated);
		}
	}

	@Override
	public boolean remove(String name) {
		Objects.requireNonNull(name, "name must not be null");
		synchronized (this.mutationLock) {
			AbacAttributeSnapshot current = this.snapshot;
			if (!current.definitions().containsKey(name)) {
				return false;
			}
			Map<String, AbacAttributeDefinition> updated = new LinkedHashMap<>(current.definitions());
			updated.remove(name);
			this.snapshot = new AbacAttributeSnapshot(current.revision() + 1, updated);
			return true;
		}
	}

	@Override
	public void replaceDefinitions(Collection<AbacAttributeDefinition> definitions) {
		Objects.requireNonNull(definitions, "definitions must not be null");
		Map<String, AbacAttributeDefinition> copy = new LinkedHashMap<>();
		for (AbacAttributeDefinition definition : definitions) {
			AbacAttributeDefinition nonNull = Objects.requireNonNull(definition,
					"definition element must not be null");
			copy.put(nonNull.name(), nonNull);
		}
		synchronized (this.mutationLock) {
			AbacAttributeSnapshot current = this.snapshot;
			this.snapshot = new AbacAttributeSnapshot(current.revision() + 1, copy);
		}
	}

	/**
	 * Creates an empty registry.
	 * @return registry with no definitions
	 */
	public static DefaultAbacAttributeRegistry empty() {
		return new DefaultAbacAttributeRegistry(true);
	}

	/**
	 * Creates a registry initialized with exactly the supplied definitions.
	 * @param definitions attribute definitions
	 * @return initialized registry
	 */
	public static DefaultAbacAttributeRegistry withDefinitions(
			Collection<AbacAttributeDefinition> definitions) {
		DefaultAbacAttributeRegistry registry = empty();
		registry.replaceDefinitions(definitions);
		return registry;
	}

}
