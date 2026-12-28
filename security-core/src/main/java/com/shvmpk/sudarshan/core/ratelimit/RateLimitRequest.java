package com.shvmpk.sudarshan.core.ratelimit;

import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable request metadata passed to a {@link RateLimiter} integration.
 *
 * <p>
 * Tokens, credentials, cookies, and query strings are intentionally excluded so
 * rate-limiter implementations never receive sensitive request secrets.
 * </p>
 */
public final class RateLimitRequest {

	private final String method;

	private final String path;

	private final Optional<String> remoteAddress;

	private final Optional<String> correlationId;

	public RateLimitRequest(String method, String path, String remoteAddress, String correlationId) {
		this.method = ImmutableData.requireText(method, "method", 16);
		this.path = ImmutableData.requireText(path, "path", 2048);
		this.remoteAddress = ImmutableData.optionalText(remoteAddress, "remoteAddress", 128);
		this.correlationId = ImmutableData.optionalText(correlationId, "correlationId", 128);
	}

	public String method() {
		return method;
	}

	public String path() {
		return path;
	}

	public Optional<String> remoteAddress() {
		return remoteAddress;
	}

	public Optional<String> correlationId() {
		return correlationId;
	}

	@Override
	public String toString() {
		return "RateLimitRequest[method=" + method + ", path=" + path + ", remoteAddress="
				+ (remoteAddress.isPresent() ? "<present>" : "none") + ", correlationId=" + correlationId.orElse("none")
				+ "]";
	}

}
