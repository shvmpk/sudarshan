package com.shvmpk.sudarshan.authorization.groups;

/**
 * Internal fail-closed signal raised when a trusted group membership source returns a
 * null or invalid result or throws.
 */
final class GroupSourceFailure extends RuntimeException {

	GroupSourceFailure() {
		super(null, null, false, false);
	}

}
