package com.shvmpk.sudarshan.policy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable policy rule matching resource, action, permission, role, group,
 * and attribute condition criteria.
 *
 * <p>All configured criteria must match. Role and group mappings constrain the
 * authenticated principal to at least one listed role or group when present;
 * both constraints apply together when both are present. Conditions must all
 * evaluate to true against trusted attribute context.</p>
 */
public final class PolicyRule {

	private static final Set<String> ALLOWED_FIELDS = Set.of("resourceType", "resourceId", "action",
			"permission", "roles", "groups", "conditions");

	private final String resourceType;

	private final String resourceId;

	private final String action;

	private final Permission permission;

	private final Set<String> roles;

	private final Set<String> groups;

	private final List<PolicyAttributeCondition> conditions;

	private PolicyRule(Builder builder) {
		this.resourceType = optionalText(builder.resourceType, "resourceType");
		this.resourceId = optionalText(builder.resourceId, "resourceId");
		this.action = optionalText(builder.action, "action");
		this.permission = (builder.permission == null) ? null : Permission.of(builder.permission);
		this.roles = PolicyValues.freezeTextSet(builder.roles, "roles");
		this.groups = PolicyValues.freezeTextSet(builder.groups, "groups");
		List<PolicyAttributeCondition> copiedConditions = new ArrayList<>(builder.conditions.size());
		for (PolicyAttributeCondition condition : builder.conditions) {
			copiedConditions.add(Objects.requireNonNull(condition, "condition must not be null"));
		}
		this.conditions = List.copyOf(copiedConditions);
		if (this.resourceId != null && this.resourceType == null) {
			throw new IllegalArgumentException("resourceId requires resourceType");
		}
		if (this.roles.size() > 64 || this.groups.size() > 64) {
			throw new IllegalArgumentException("rule role and group selectors must contain at most 64 values each");
		}
		if (this.conditions.size() > 64) {
			throw new IllegalArgumentException("rule must contain at most 64 conditions");
		}
		if (this.resourceType == null && this.action == null && this.permission == null && this.roles.isEmpty()
				&& this.groups.isEmpty() && this.conditions.isEmpty()) {
			throw new IllegalArgumentException("rule must define at least one selector");
		}
	}

	private static String optionalText(String value, String field) {
		return (value == null) ? null : ImmutableData.requireText(value, field, 512);
	}

	public static Builder builder() {
		return new Builder();
	}

	public Optional<String> resourceType() {
		return Optional.ofNullable(this.resourceType);
	}

	public Optional<String> resourceId() {
		return Optional.ofNullable(this.resourceId);
	}

	public Optional<String> action() {
		return Optional.ofNullable(this.action);
	}

	public Optional<Permission> permission() {
		return Optional.ofNullable(this.permission);
	}

	public Set<String> roles() {
		return this.roles;
	}

	public Set<String> groups() {
		return this.groups;
	}

	public List<PolicyAttributeCondition> conditions() {
		return this.conditions;
	}

	Map<String, Object> toMap() {
		Map<String, Object> map = new LinkedHashMap<>();
		if (this.resourceType != null) {
			map.put("resourceType", this.resourceType);
		}
		if (this.resourceId != null) {
			map.put("resourceId", this.resourceId);
		}
		if (this.action != null) {
			map.put("action", this.action);
		}
		if (this.permission != null) {
			map.put("permission", this.permission.name());
		}
		if (!this.roles.isEmpty()) {
			map.put("roles", List.copyOf(this.roles));
		}
		if (!this.groups.isEmpty()) {
			map.put("groups", List.copyOf(this.groups));
		}
		if (!this.conditions.isEmpty()) {
			List<Map<String, Object>> encodedConditions = new ArrayList<>(this.conditions.size());
			for (PolicyAttributeCondition condition : this.conditions) {
				encodedConditions.add(condition.toMap());
			}
			map.put("conditions", Collections.unmodifiableList(encodedConditions));
		}
		return Collections.unmodifiableMap(map);
	}

	static PolicyRule fromMap(Object raw, String field) {
		if (!(raw instanceof Map<?, ?> map)) {
			throw invalid(field + " must be an object");
		}
		for (Object key : map.keySet()) {
			if (!(key instanceof String name) || !ALLOWED_FIELDS.contains(name)) {
				throw invalid(field + " contains unsupported rule fields");
			}
		}
		String resourceType = optionalString(map, "resourceType", field);
		String resourceId = optionalString(map, "resourceId", field);
		String action = optionalString(map, "action", field);
		String permission = optionalString(map, "permission", field);
		List<String> roles = optionalStringList(map, "roles", field);
		List<String> groups = optionalStringList(map, "groups", field);
		List<PolicyAttributeCondition> conditions = optionalConditions(map, field);
		Builder builder = builder();
		if (resourceType != null) {
			builder.resourceType(resourceType);
		}
		if (resourceId != null) {
			builder.resourceId(resourceId);
		}
		if (action != null) {
			builder.action(action);
		}
		if (permission != null) {
			builder.permission(permission);
		}
		if (roles != null) {
			builder.roles(roles);
		}
		if (groups != null) {
			builder.groups(groups);
		}
		if (conditions != null) {
			builder.conditions(conditions);
		}
		try {
			return builder.build();
		}
		catch (IllegalArgumentException failure) {
			throw invalid(field + " is invalid: " + failure.getMessage());
		}
	}

	private static String optionalString(Map<?, ?> map, String key, String field) {
		if (!map.containsKey(key)) {
			return null;
		}
		Object value = map.get(key);
		if (!(value instanceof String text)) {
			throw invalid(field + "." + key + " must be a non-blank string");
		}
		return text;
	}

	private static List<String> optionalStringList(Map<?, ?> map, String key, String field) {
		if (!map.containsKey(key)) {
			return null;
		}
		Object value = map.get(key);
		if (!(value instanceof List<?> list) || list.isEmpty()) {
			throw invalid(field + "." + key + " must be a non-empty list of strings");
		}
		List<String> copy = new ArrayList<>(list.size());
		for (Object element : list) {
			if (!(element instanceof String text)) {
				throw invalid(field + "." + key + " must contain only strings");
			}
			copy.add(text);
		}
		return copy;
	}

	private static List<PolicyAttributeCondition> optionalConditions(Map<?, ?> map, String field) {
		if (!map.containsKey("conditions")) {
			return null;
		}
		Object value = map.get("conditions");
		if (!(value instanceof List<?> list) || list.isEmpty()) {
			throw invalid(field + ".conditions must be a non-empty list of condition objects");
		}
		List<PolicyAttributeCondition> conditions = new ArrayList<>(list.size());
		for (int index = 0; index < list.size(); index++) {
			conditions.add(PolicyAttributeCondition.fromMap(list.get(index),
					field + ".conditions[" + index + "]"));
		}
		return conditions;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof PolicyRule that)) {
			return false;
		}
		return Objects.equals(this.resourceType, that.resourceType)
				&& Objects.equals(this.resourceId, that.resourceId)
				&& Objects.equals(this.action, that.action)
				&& Objects.equals(this.permission, that.permission)
				&& this.roles.equals(that.roles)
				&& this.groups.equals(that.groups)
				&& this.conditions.equals(that.conditions);
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.resourceType, this.resourceId, this.action, this.permission, this.roles,
				this.groups, this.conditions);
	}

	@Override
	public String toString() {
		return "PolicyRule[resourceType=" + (this.resourceType != null)
				+ ", resourceId=" + (this.resourceId != null)
				+ ", action=" + (this.action != null)
				+ ", permission=" + (this.permission != null)
				+ ", roles=" + this.roles.size()
				+ ", groups=" + this.groups.size()
				+ ", conditions=" + this.conditions.size() + "]";
	}

	private static PolicyValidationException invalid(String message) {
		return new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID, message);
	}

	public static final class Builder {

		private String resourceType;

		private String resourceId;

		private String action;

		private String permission;

		private final Set<String> roles = new LinkedHashSet<>();

		private final Set<String> groups = new LinkedHashSet<>();

		private final List<PolicyAttributeCondition> conditions = new ArrayList<>();

		private Builder() {
		}

		public Builder resourceType(String resourceType) {
			this.resourceType = resourceType;
			return this;
		}

		public Builder resourceId(String resourceId) {
			this.resourceId = resourceId;
			return this;
		}

		public Builder action(String action) {
			this.action = action;
			return this;
		}

		public Builder permission(String permission) {
			this.permission = permission;
			return this;
		}

		public Builder permission(Permission permission) {
			Objects.requireNonNull(permission, "permission must not be null");
			this.permission = permission.name();
			return this;
		}

		public Builder role(String role) {
			this.roles.add(Objects.requireNonNull(role, "role must not be null"));
			return this;
		}

		public Builder roles(Collection<String> roles) {
			Objects.requireNonNull(roles, "roles must not be null");
			this.roles.clear();
			this.roles.addAll(roles);
			return this;
		}

		public Builder group(String group) {
			this.groups.add(Objects.requireNonNull(group, "group must not be null"));
			return this;
		}

		public Builder groups(Collection<String> groups) {
			Objects.requireNonNull(groups, "groups must not be null");
			this.groups.clear();
			this.groups.addAll(groups);
			return this;
		}

		public Builder condition(PolicyAttributeCondition condition) {
			this.conditions.add(Objects.requireNonNull(condition, "condition must not be null"));
			return this;
		}

		public Builder conditions(Collection<PolicyAttributeCondition> conditions) {
			Objects.requireNonNull(conditions, "conditions must not be null");
			this.conditions.clear();
			this.conditions.addAll(conditions);
			return this;
		}

		public PolicyRule build() {
			return new PolicyRule(this);
		}

	}

}
