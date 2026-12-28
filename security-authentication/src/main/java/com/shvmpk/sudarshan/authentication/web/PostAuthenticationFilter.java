package com.shvmpk.sudarshan.authentication.web;

import java.util.Objects;

import jakarta.servlet.Filter;
import org.springframework.core.Ordered;

/**
 * Extension point allowing optional modules (such as multi-tenancy or MFA) to contribute
 * servlet filters executed immediately after bearer-token authentication without coupling
 * the Basic filter chain to optional modules.
 */
public final class PostAuthenticationFilter implements Ordered {

	private final Filter filter;

	private final int order;

	public PostAuthenticationFilter(Filter filter, int order) {
		this.filter = Objects.requireNonNull(filter, "filter must not be null");
		this.order = order;
	}

	public Filter filter() {
		return this.filter;
	}

	@Override
	public int getOrder() {
		return this.order;
	}

}
