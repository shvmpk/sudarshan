package com.shvmpk.sudarshan.core.identity;

import java.util.Optional;

/**
 * Immutable user lookup criteria.
 *
 * <p>
 * Filters are optional and use only application-supplied values. Search terms are
 * redacted from {@link #toString()} to avoid leaking personal data into logs.
 * </p>
 */
public final class UserSearchQuery {

	private static final int DEFAULT_MAX_RESULTS = 100;

	private static final int MAX_RESULTS_LIMIT = 1000;

	private final String username;

	private final String email;

	private final String search;

	private final Boolean enabled;

	private final boolean exact;

	private final int firstResult;

	private final int maxResults;

	private UserSearchQuery(Builder builder) {
		this.username = builder.username;
		this.email = builder.email;
		this.search = builder.search;
		this.enabled = builder.enabled;
		this.exact = builder.exact;
		this.firstResult = builder.firstResult;
		this.maxResults = builder.maxResults;
	}

	public static Builder builder() {
		return new Builder();
	}

	public static UserSearchQuery all() {
		return builder().build();
	}

	public Optional<String> username() {
		return Optional.ofNullable(this.username);
	}

	public Optional<String> email() {
		return Optional.ofNullable(this.email);
	}

	public Optional<String> search() {
		return Optional.ofNullable(this.search);
	}

	public Optional<Boolean> enabled() {
		return Optional.ofNullable(this.enabled);
	}

	public boolean exact() {
		return this.exact;
	}

	public int firstResult() {
		return this.firstResult;
	}

	public int maxResults() {
		return this.maxResults;
	}

	@Override
	public String toString() {
		int filters = (this.username != null ? 1 : 0) + (this.email != null ? 1 : 0) + (this.search != null ? 1 : 0)
				+ (this.enabled != null ? 1 : 0);
		return "UserSearchQuery[filters=" + filters + ", exact=" + this.exact + ", firstResult=" + this.firstResult
				+ ", maxResults=" + this.maxResults + "]";
	}

	/**
	 * Builder for {@link UserSearchQuery}.
	 */
	public static final class Builder {

		private String username;

		private String email;

		private String search;

		private Boolean enabled;

		private boolean exact;

		private int firstResult;

		private int maxResults = DEFAULT_MAX_RESULTS;

		private Builder() {
		}

		public Builder username(String username) {
			this.username = IdentityValidation.requireText(username, "username", 255);
			return this;
		}

		public Builder email(String email) {
			this.email = IdentityValidation.requireText(email, "email", 320);
			return this;
		}

		public Builder search(String search) {
			this.search = IdentityValidation.requireText(search, "search", 255);
			return this;
		}

		public Builder enabled(boolean enabled) {
			this.enabled = enabled;
			return this;
		}

		public Builder exact(boolean exact) {
			this.exact = exact;
			return this;
		}

		public Builder firstResult(int firstResult) {
			if (firstResult < 0) {
				throw new IllegalArgumentException("firstResult must not be negative");
			}
			this.firstResult = firstResult;
			return this;
		}

		public Builder maxResults(int maxResults) {
			if (maxResults < 1 || maxResults > MAX_RESULTS_LIMIT) {
				throw new IllegalArgumentException("maxResults must be between 1 and " + MAX_RESULTS_LIMIT);
			}
			this.maxResults = maxResults;
			return this;
		}

		public UserSearchQuery build() {
			return new UserSearchQuery(this);
		}

	}

}
