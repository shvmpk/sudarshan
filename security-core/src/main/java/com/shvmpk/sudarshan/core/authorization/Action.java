package com.shvmpk.sudarshan.core.authorization;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Application-defined action that is requested against a resource.
 *
 * @param name action name
 */
public record Action(String name) {

	public Action {
		name = ImmutableData.requireText(name, "action", 512);
	}

	public static Action of(String name) {
		return new Action(name);
	}
}
