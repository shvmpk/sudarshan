package com.shvmpk.sudarshan.autoconfigure.config;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * JWT validation settings bound from {@code enterprise.security.jwt.*}.
 *
 * <p>Validation is deny-by-default and secure-by-default: only asymmetric
 * JWS signature algorithms listed in {@code allowed-algorithms} are accepted,
 * issuer and audience validation cannot be disabled, and clock skew is
 * bounded. Values are validated with the always-active Basic group so startup
 * fails before any decoder bean is created when settings are unsafe.</p>
 */
@ConfigurationProperties(prefix = "enterprise.security.jwt")
public class JwtProperties {

	private static final Set<String> ALLOWED_SIGNATURE_ALGORITHMS = Set.of(
			"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512");

	private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

	/**
	 * Validates the token issuer against the configured issuer. This is a
	 * locked Basic protection and cannot be disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_VALIDATE_ISSUER_LOCKED)
	private boolean validateIssuer = true;

	/**
	 * Validates the token audience against the configured client/audience.
	 * This is a locked Basic protection and cannot be disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_VALIDATE_AUDIENCE_LOCKED)
	private boolean validateAudience = true;

	/**
	 * Allowed JWS signature algorithm names. Defaults to {@code RS256}.
	 * {@code none} and shared-secret HMAC algorithms are never allowed.
	 */
	private List<String> allowedAlgorithms = new ArrayList<>(List.of("RS256"));

	/**
	 * Optional explicit JWK Set URI. When omitted, the decoder resolves the
	 * JWK Set URI through OIDC discovery at the configured issuer.
	 */
	private String jwkSetUri;

	/**
	 * Maximum accepted clock skew when validating time-based claims. Defaults
	 * to 30 seconds and must be between zero and five minutes.
	 */
	private Duration clockSkew = Duration.ofSeconds(30);

	/**
	 * Claim names that must be present and non-empty in every access token.
	 * Defaults to {@code sub} and {@code exp}; both are always required.
	 */
	private List<String> requiredClaims = new ArrayList<>(List.of("sub", "exp"));

	/**
	 * Allowed JOSE header {@code typ} values. Defaults to {@code JWT} and
	 * {@code at+jwt}; a missing header type is rejected.
	 */
	private List<String> allowedTokenTypes = new ArrayList<>(List.of("JWT", "at+jwt"));

	/**
	 * Expected payload {@code typ} claim identifying an access token. Keycloak
	 * access tokens carry {@code typ=Bearer}; ID tokens must not be accepted.
	 */
	private String tokenType = "Bearer";

	/**
	 * Accepted token audiences. When empty, the configured
	 * {@code enterprise.security.keycloak.client-id} (or the matching additional
	 * client registration) is the required audience.
	 */
	private List<String> audiences = new ArrayList<>();

	public boolean isValidateIssuer() {
		return validateIssuer;
	}

	public void setValidateIssuer(boolean validateIssuer) {
		this.validateIssuer = validateIssuer;
	}

	public boolean isValidateAudience() {
		return validateAudience;
	}

	public void setValidateAudience(boolean validateAudience) {
		this.validateAudience = validateAudience;
	}

	public List<String> getAllowedAlgorithms() {
		return Collections.unmodifiableList(allowedAlgorithms);
	}

	public void setAllowedAlgorithms(List<String> allowedAlgorithms) {
		this.allowedAlgorithms = (allowedAlgorithms == null) ? new ArrayList<>() : new ArrayList<>(allowedAlgorithms);
	}

	/**
	 * Checks the configured signature-algorithm allowlist.
	 * @return {@code true} when at least one asymmetric JWS algorithm is allowed
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_ALLOWED_ALGORITHMS_INVALID)
	public boolean isAllowedAlgorithmsValid() {
		if (allowedAlgorithms == null || allowedAlgorithms.isEmpty()) {
			return false;
		}
		for (String algorithm : allowedAlgorithms) {
			if (algorithm == null
					|| !ALLOWED_SIGNATURE_ALGORITHMS.contains(algorithm.trim().toUpperCase(Locale.ROOT))) {
				return false;
			}
		}
		return true;
	}

	public String getJwkSetUri() {
		return jwkSetUri;
	}

	public void setJwkSetUri(String jwkSetUri) {
		this.jwkSetUri = (jwkSetUri == null || jwkSetUri.isBlank()) ? null : jwkSetUri.trim();
	}

	/**
	 * Checks the optional JWK Set URI.
	 * @return {@code true} when unset or an absolute http(s) URI without userinfo
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_JWK_SET_URI_INVALID)
	public boolean isJwkSetUriValid() {
		if (jwkSetUri == null) {
			return true;
		}
		try {
			URI uri = URI.create(jwkSetUri);
			String scheme = uri.getScheme();
			return uri.isAbsolute() && ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
					&& uri.getHost() != null && !uri.getHost().isBlank()
					&& uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null;
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	public Duration getClockSkew() {
		return clockSkew;
	}

	public void setClockSkew(Duration clockSkew) {
		this.clockSkew = clockSkew;
	}

	/**
	 * Checks the configured clock skew bounds.
	 * @return {@code true} when between zero and five minutes
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_CLOCK_SKEW_INVALID)
	public boolean isClockSkewValid() {
		return clockSkew != null && !clockSkew.isNegative() && clockSkew.compareTo(MAX_CLOCK_SKEW) <= 0;
	}

	public List<String> getRequiredClaims() {
		return Collections.unmodifiableList(requiredClaims);
	}

	public void setRequiredClaims(List<String> requiredClaims) {
		this.requiredClaims = (requiredClaims == null) ? new ArrayList<>() : new ArrayList<>(requiredClaims);
	}

	/**
	 * Checks required claim names.
	 * @return {@code true} when non-blank and includes {@code sub} and {@code exp}
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_REQUIRED_CLAIMS_INVALID)
	public boolean isRequiredClaimsValid() {
		if (requiredClaims == null || requiredClaims.isEmpty()) {
			return false;
		}
		boolean subject = false;
		boolean expiry = false;
		for (String claim : requiredClaims) {
			if (claim == null || claim.isBlank()) {
				return false;
			}
			String trimmed = claim.trim();
			subject |= "sub".equals(trimmed);
			expiry |= "exp".equals(trimmed);
		}
		return subject && expiry;
	}

	public List<String> getAllowedTokenTypes() {
		return Collections.unmodifiableList(allowedTokenTypes);
	}

	public void setAllowedTokenTypes(List<String> allowedTokenTypes) {
		this.allowedTokenTypes = (allowedTokenTypes == null) ? new ArrayList<>() : new ArrayList<>(allowedTokenTypes);
	}

	/**
	 * Checks allowed JOSE header type values.
	 * @return {@code true} when non-empty and every value is non-blank
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_ALLOWED_TOKEN_TYPES_INVALID)
	public boolean isAllowedTokenTypesValid() {
		if (allowedTokenTypes == null || allowedTokenTypes.isEmpty()) {
			return false;
		}
		for (String tokenTypeValue : allowedTokenTypes) {
			if (tokenTypeValue == null || tokenTypeValue.isBlank()) {
				return false;
			}
		}
		return true;
	}

	public String getTokenType() {
		return tokenType;
	}

	public void setTokenType(String tokenType) {
		this.tokenType = tokenType;
	}

	/**
	 * Checks the required payload token type claim.
	 * @return {@code true} when non-blank
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_TOKEN_TYPE_INVALID)
	public boolean isTokenTypeValid() {
		return tokenType != null && !tokenType.isBlank();
	}

	public List<String> getAudiences() {
		return Collections.unmodifiableList(audiences);
	}

	public void setAudiences(List<String> audiences) {
		this.audiences = (audiences == null) ? new ArrayList<>() : new ArrayList<>(audiences);
	}

	/**
	 * Checks configured audience values.
	 * @return {@code true} when empty (client-id fallback) or every value is non-blank
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class, message = ValidationMessages.JWT_AUDIENCES_INVALID)
	public boolean isAudiencesValid() {
		if (audiences == null) {
			return false;
		}
		for (String audience : audiences) {
			if (audience == null || audience.isBlank()) {
				return false;
			}
		}
		return true;
	}

	@Override
	public String toString() {
		return "JwtProperties[validateIssuer=" + validateIssuer
				+ ", validateAudience=" + validateAudience
				+ ", allowedAlgorithms=" + allowedAlgorithms.size()
				+ ", jwkSetUriConfigured=" + (jwkSetUri != null && !jwkSetUri.isBlank())
				+ ", clockSkew=" + clockSkew
				+ ", requiredClaims=" + requiredClaims.size()
				+ ", allowedTokenTypes=" + allowedTokenTypes.size()
				+ ", tokenTypeConfigured=" + (tokenType != null && !tokenType.isBlank())
				+ ", audiences=" + audiences.size() + "]";
	}
}
