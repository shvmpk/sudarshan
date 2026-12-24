package com.shvmpk.sudarshan.abac;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Immutable ABAC requirement combining one or more conditions that must all be
 * satisfied.
 */
public final class AbacRequirement {

	private final List<AbacCondition> conditions;

	/**
	 * Creates a requirement that all supplied conditions must satisfy.
	 * @param conditions conditions; must contain at least one non-null condition
	 */
	public AbacRequirement(Collection<AbacCondition> conditions) {
		Objects.requireNonNull(conditions, "conditions must not be null");
		if (conditions.isEmpty()) {
			throw new IllegalArgumentException("conditions must contain at least one condition");
		}
		List<AbacCondition> copy = new ArrayList<>(conditions.size());
		for (AbacCondition condition : conditions) {
			copy.add(Objects.requireNonNull(condition, "condition must not be null"));
		}
		this.conditions = List.copyOf(copy);
	}

	/**
	 * Creates a requirement from conditions.
	 * @param conditions conditions all of which must hold
	 * @return requirement
	 */
	public static AbacRequirement allOf(AbacCondition... conditions) {
		Objects.requireNonNull(conditions, "conditions must not be null");
		return new AbacRequirement(Arrays.asList(conditions));
	}

	/**
	 * Creates a requirement from a condition collection.
	 * @param conditions conditions all of which must hold
	 * @return requirement
	 */
	public static AbacRequirement allOf(Collection<AbacCondition> conditions) {
		return new AbacRequirement(conditions);
	}

	/**
	 * Returns the immutable conditions in this requirement.
	 * @return conditions
	 */
	public List<AbacCondition> conditions() {
		return this.conditions;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof AbacRequirement that)) {
			return false;
		}
		return this.conditions.equals(that.conditions);
	}

	@Override
	public int hashCode() {
		return this.conditions.hashCode();
	}

	@Override
	public String toString() {
		return "AbacRequirement[conditions=" + this.conditions.size() + "]";
	}

}
