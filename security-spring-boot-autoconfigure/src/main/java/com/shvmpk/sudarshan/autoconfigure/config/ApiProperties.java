package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.shvmpk.sudarshan.authentication.web.CsrfProtectionMode;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Basic API security baseline settings bound from
 * {@code enterprise.security.api.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.api")
public class ApiProperties {

	/**
	 * Explicit request path patterns permitted without authentication. Empty by
	 * default so every endpoint is denied unless explicitly configured. Broad
	 * wildcards such as {@code /*} and {@code /**} are rejected.
	 */
	private List<String> publicPaths = new ArrayList<>();

	/**
	 * CSRF protection mode. Defaults to {@code stateless-bearer}; no disabled
	 * mode is supported.
	 */
	private CsrfProtectionMode csrfMode = CsrfProtectionMode.STATELESS_BEARER;

	public List<String> getPublicPaths() {
		return Collections.unmodifiableList(publicPaths);
	}

	public void setPublicPaths(List<String> publicPaths) {
		this.publicPaths = (publicPaths == null) ? new ArrayList<>() : new ArrayList<>(publicPaths);
	}

	public CsrfProtectionMode getCsrfMode() {
		return csrfMode;
	}

	public void setCsrfMode(CsrfProtectionMode csrfMode) {
		this.csrfMode = csrfMode;
	}

	@Override
	public String toString() {
		return "ApiProperties[publicPathsCount=" + publicPaths.size()
				+ ", csrfMode=" + csrfMode + "]";
	}

}
