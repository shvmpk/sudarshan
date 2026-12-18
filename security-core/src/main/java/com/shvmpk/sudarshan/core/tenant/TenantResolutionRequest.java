package com.shvmpk.sudarshan.core.tenant;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable, framework-agnostic input supplied to a {@link TenantResolver}.
 *
 * <p>Host, header, and attribute values are untrusted request data until a
 * resolver validates them against the authenticated identity and authorized
 * tenant membership.</p>
 */
public final class TenantResolutionRequest {

	private final Optional<AuthenticationContext> authentication;
	private final Optional<String> host;
	private final Map<String, List<String>> headers;
	private final Map<String, Object> attributes;

	private TenantResolutionRequest(Builder builder) {
		this.authentication = Optional.ofNullable(builder.authentication);
		this.host = ImmutableData.optionalText(builder.host, "host", 512);
		this.headers = ImmutableData.freezeHeaders(builder.headers);
		this.attributes = ImmutableData.freezeStringMap(builder.attributes, "attributes", 256);
	}

	public static Builder builder() {
		return new Builder();
	}

	public Optional<AuthenticationContext> authentication() {
		return authentication;
	}

	public Optional<String> host() {
		return host;
	}

	/**
	 * Returns request headers with case-insensitive, lower-case names.
	 *
	 * @return immutable header map
	 */
	public Map<String, List<String>> headers() {
		return headers;
	}

	/**
	 * Returns the values for a header name using case-insensitive lookup.
	 *
	 * @param name header name
	 * @return immutable list of header values, or an empty list
	 */
	public List<String> headerValues(String name) {
		Objects.requireNonNull(name, "header name must not be null");
		return headers.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
	}

	public Map<String, Object> attributes() {
		return attributes;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof TenantResolutionRequest that)) {
			return false;
		}
		return authentication.equals(that.authentication)
				&& host.equals(that.host)
				&& headers.equals(that.headers)
				&& attributes.equals(that.attributes);
	}

	@Override
	public int hashCode() {
		return Objects.hash(authentication, host, headers, attributes);
	}

	@Override
	public String toString() {
		return "TenantResolutionRequest[authenticated=" + authentication.isPresent()
				+ ", hostPresent=" + host.isPresent()
				+ ", headers=" + headers.size()
				+ ", attributes=" + attributes.size() + "]";
	}

	public static final class Builder {

		private AuthenticationContext authentication;
		private String host;
		private final Map<String, List<String>> headers = new LinkedHashMap<>();
		private final Map<String, Object> attributes = new LinkedHashMap<>();

		private Builder() {
		}

		public Builder authentication(AuthenticationContext authentication) {
			this.authentication = Objects.requireNonNull(authentication, "authentication must not be null");
			return this;
		}

		public Builder host(String host) {
			this.host = host;
			return this;
		}

		public Builder headers(Map<String, ? extends Collection<String>> headers) {
			Objects.requireNonNull(headers, "headers must not be null");
			this.headers.clear();
			for (Map.Entry<String, ? extends Collection<String>> entry : headers.entrySet()) {
				this.headers.put(entry.getKey(), List.copyOf(entry.getValue()));
			}
			return this;
		}

		public Builder header(String name, String... values) {
			Objects.requireNonNull(name, "header name must not be null");
			Objects.requireNonNull(values, "header values must not be null");
			this.headers.put(name, List.of(values));
			return this;
		}

		public Builder attributes(Map<String, ?> attributes) {
			Objects.requireNonNull(attributes, "attributes must not be null");
			this.attributes.clear();
			this.attributes.putAll(attributes);
			return this;
		}

		public Builder attribute(String name, Object value) {
			this.attributes.put(Objects.requireNonNull(name, "attribute name must not be null"),
					Objects.requireNonNull(value, "attribute value must not be null"));
			return this;
		}

		public TenantResolutionRequest build() {
			return new TenantResolutionRequest(this);
		}
	}
}
