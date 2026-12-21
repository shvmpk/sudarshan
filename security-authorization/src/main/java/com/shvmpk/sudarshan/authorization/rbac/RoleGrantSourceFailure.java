package com.shvmpk.sudarshan.authorization.rbac;

/**
 * Internal fail-closed signal raised when a trusted role grant source returns
 * a null or invalid result or throws.
 */
final class RoleGrantSourceFailure extends RuntimeException {

	RoleGrantSourceFailure() {
		super(null, null, false, false);
	}

}
