package com.shvmpk.sudarshan.autoconfigure;

import java.util.List;

/**
 * Sanitized startup configuration failure.
 *
 * <p>
 * Messages identify property names, valid values, and remediation only. Raw binding
 * exceptions are intentionally not attached as causes because they can contain rejected
 * user-supplied values, credentials, or service URLs.
 * </p>
 */
public class SudarshanConfigurationException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final List<String> messages;

	public SudarshanConfigurationException(String message) {
		this(List.of(message));
	}

	public SudarshanConfigurationException(List<String> messages) {
		super(String.join("; ", List.copyOf(messages)));
		this.messages = List.copyOf(messages);
	}

	/**
	 * Returns every sanitized validation message collected before startup was aborted.
	 * @return immutable list of sanitized messages
	 */
	public List<String> getMessages() {
		return this.messages;
	}

}
