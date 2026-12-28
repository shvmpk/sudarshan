package com.shvmpk.sudarshan.authorization.groups;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable application-defined group identity.
 *
 * <p>
 * No group names are predefined by the framework. Slash-delimited group paths (for
 * example Keycloak nested groups such as {@code /finance/accounts}) inherit parent path
 * membership during evaluation; other names inherit only through explicit hierarchy
 * links.
 * </p>
 */
public final class Group {

	private final String name;

	private Group(String name) {
		this.name = ImmutableData.requireText(name, "group", 512);
	}

	/**
	 * Creates a group identity.
	 * @param name application-defined group name or path
	 * @return group identity
	 */
	public static Group of(String name) {
		return new Group(name);
	}

	public String name() {
		return name;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof Group that)) {
			return false;
		}
		return name.equals(that.name);
	}

	@Override
	public int hashCode() {
		return name.hashCode();
	}

	@Override
	public String toString() {
		return "Group[name=" + name + "]";
	}

}
