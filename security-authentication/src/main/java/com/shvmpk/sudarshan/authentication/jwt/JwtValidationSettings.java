package com.shvmpk.sudarshan.authentication.jwt;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;

/**
 * Immutable JWT validation policy for a single issuer / resource-server registration.
 *
 * <p>
 * All settings are validated eagerly so unsafe combinations fail before a decoder can
 * accept a token. Confidential values are never echoed in exception messages.
 * </p>
 */
public final class JwtValidationSettings {

	private static final Set<String> ALLOWED_SIGNATURE_ALGORITHMS = Set.of("RS256", "RS384", "RS512", "PS256", "PS384",
			"PS512", "ES256", "ES384", "ES512");

	private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

	private final String issuer;

	private final String jwkSetUri;

	private final List<String> audiences;

	private final List<String> allowedAlgorithms;

	private final List<String> requiredClaims;

	private final List<String> allowedTokenTypes;

	private final String tokenType;

	private final Duration clockSkew;

	private JwtValidationSettings(Builder builder) {
		this.issuer = requireText(builder.issuer, "issuer");
		this.jwkSetUri = (builder.jwkSetUri == null || builder.jwkSetUri.isBlank()) ? null : builder.jwkSetUri.trim();
		if (builder.audiences == null || builder.audiences.isEmpty()) {
			throw new IllegalArgumentException("audiences must not be empty");
		}
		List<String> audienceCopy = new ArrayList<>();
		for (String audience : builder.audiences) {
			audienceCopy.add(requireText(audience, "audience"));
		}
		this.audiences = List.copyOf(audienceCopy);
		if (builder.allowedAlgorithms == null || builder.allowedAlgorithms.isEmpty()) {
			throw new IllegalArgumentException("allowedAlgorithms must not be empty");
		}
		List<String> algorithmCopy = new ArrayList<>();
		for (String algorithm : builder.allowedAlgorithms) {
			String normalized = requireText(algorithm, "allowedAlgorithm").toUpperCase(Locale.ROOT);
			if (!ALLOWED_SIGNATURE_ALGORITHMS.contains(normalized)) {
				throw new IllegalArgumentException("unsupported JWS signature algorithm");
			}
			algorithmCopy.add(normalized);
		}
		this.allowedAlgorithms = List.copyOf(new LinkedHashSet<>(algorithmCopy));
		if (builder.requiredClaims == null || builder.requiredClaims.isEmpty()) {
			throw new IllegalArgumentException("requiredClaims must not be empty");
		}
		Set<String> claimCopy = new LinkedHashSet<>();
		for (String claim : builder.requiredClaims) {
			claimCopy.add(requireText(claim, "requiredClaim"));
		}
		if (!claimCopy.contains("sub") || !claimCopy.contains("exp")) {
			throw new IllegalArgumentException("requiredClaims must include sub and exp");
		}
		this.requiredClaims = List.copyOf(claimCopy);
		if (builder.allowedTokenTypes == null || builder.allowedTokenTypes.isEmpty()) {
			throw new IllegalArgumentException("allowedTokenTypes must not be empty");
		}
		List<String> typeCopy = new ArrayList<>();
		for (String allowedType : builder.allowedTokenTypes) {
			typeCopy.add(requireText(allowedType, "allowedTokenType"));
		}
		this.allowedTokenTypes = List.copyOf(typeCopy);
		this.tokenType = requireText(builder.tokenType, "tokenType");
		Duration skew = builder.clockSkew;
		if (skew == null) {
			throw new IllegalArgumentException("clockSkew must not be null");
		}
		if (skew.isNegative() || skew.compareTo(MAX_CLOCK_SKEW) > 0) {
			throw new IllegalArgumentException("clockSkew must be between 0s and 300s");
		}
		this.clockSkew = skew;
	}

	public static Builder builder() {
		return new Builder();
	}

	public String issuer() {
		return issuer;
	}

	public String jwkSetUri() {
		return jwkSetUri;
	}

	public List<String> audiences() {
		return audiences;
	}

	public List<String> allowedAlgorithms() {
		return allowedAlgorithms;
	}

	public List<String> requiredClaims() {
		return requiredClaims;
	}

	public List<String> allowedTokenTypes() {
		return allowedTokenTypes;
	}

	public String tokenType() {
		return tokenType;
	}

	public Duration clockSkew() {
		return clockSkew;
	}

	/**
	 * Resolves the configured allowlist to Spring Security signature algorithms.
	 * @return immutable set of allowed signature algorithms
	 */
	public Set<SignatureAlgorithm> signatureAlgorithms() {
		Set<SignatureAlgorithm> algorithms = new LinkedHashSet<>();
		for (String name : allowedAlgorithms) {
			SignatureAlgorithm algorithm = SignatureAlgorithm.from(name);
			if (algorithm == null) {
				throw new IllegalArgumentException("unsupported JWS signature algorithm");
			}
			algorithms.add(algorithm);
		}
		return Collections.unmodifiableSet(algorithms);
	}

	private static String requireText(String value, String name) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(name + " must not be blank");
		}
		return value.trim();
	}

	@Override
	public String toString() {
		return "JwtValidationSettings[issuerConfigured=true, jwkSetUriConfigured=" + (jwkSetUri != null)
				+ ", audiences=" + audiences.size() + ", allowedAlgorithms=" + allowedAlgorithms + ", requiredClaims="
				+ requiredClaims + ", allowedTokenTypes=" + allowedTokenTypes + ", tokenTypeConfigured=true, clockSkew="
				+ clockSkew + "]";
	}

	/** Builder with secure defaults matching the configuration defaults. */
	public static final class Builder {

		private String issuer;

		private String jwkSetUri;

		private List<String> audiences = new ArrayList<>();

		private List<String> allowedAlgorithms = new ArrayList<>(List.of("RS256"));

		private List<String> requiredClaims = new ArrayList<>(List.of("sub", "exp"));

		private List<String> allowedTokenTypes = new ArrayList<>(List.of("JWT", "at+jwt"));

		private String tokenType = "Bearer";

		private Duration clockSkew = Duration.ofSeconds(30);

		private Builder() {
		}

		public Builder issuer(String issuer) {
			this.issuer = issuer;
			return this;
		}

		public Builder jwkSetUri(String jwkSetUri) {
			this.jwkSetUri = jwkSetUri;
			return this;
		}

		public Builder audiences(List<String> audiences) {
			this.audiences = (audiences == null) ? new ArrayList<>() : new ArrayList<>(audiences);
			return this;
		}

		public Builder audience(String audience) {
			this.audiences.add(audience);
			return this;
		}

		public Builder allowedAlgorithms(List<String> allowedAlgorithms) {
			this.allowedAlgorithms = (allowedAlgorithms == null) ? new ArrayList<>()
					: new ArrayList<>(allowedAlgorithms);
			return this;
		}

		public Builder requiredClaims(List<String> requiredClaims) {
			this.requiredClaims = (requiredClaims == null) ? new ArrayList<>() : new ArrayList<>(requiredClaims);
			return this;
		}

		public Builder allowedTokenTypes(List<String> allowedTokenTypes) {
			this.allowedTokenTypes = (allowedTokenTypes == null) ? new ArrayList<>()
					: new ArrayList<>(allowedTokenTypes);
			return this;
		}

		public Builder tokenType(String tokenType) {
			this.tokenType = tokenType;
			return this;
		}

		public Builder clockSkew(Duration clockSkew) {
			this.clockSkew = clockSkew;
			return this;
		}

		public JwtValidationSettings build() {
			return new JwtValidationSettings(this);
		}

	}

}
