package com.shvmpk.sudarshan.authentication.web;

/**
 * Supported CSRF protection modes for the Basic security filter chain.
 *
 * <p>
 * No blanket disabled mode exists. Every mode keeps Spring Security's CSRF filter active
 * while matching protection to how credentials travel.
 * </p>
 */
public enum CsrfProtectionMode {

	/**
	 * Default mode for stateless bearer-token APIs. Requires CSRF only when an existing
	 * HTTP session or ambient session/CSRF cookie is present; pure bearer-token requests
	 * and sessionless public requests do not require a CSRF token.
	 */
	STATELESS_BEARER,

	/**
	 * Mode for cookie/session-backed web applications or SPAs. Enforces CSRF validation
	 * on every state-changing HTTP method using an {@code XSRF-TOKEN} cookie and
	 * {@code X-XSRF-TOKEN} header.
	 */
	COOKIE_SESSION

}
