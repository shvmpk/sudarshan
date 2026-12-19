package com.shvmpk.sudarshan.autoconfigure.config;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;

import jakarta.validation.constraints.AssertTrue;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * JWT validation settings bound from {@code enterprise.security.jwt.*}.
 */
@ConfigurationProperties(prefix = "enterprise.security.jwt")
public class JwtProperties {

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

	@Override
	public String toString() {
		return "JwtProperties[validateIssuer=" + validateIssuer
				+ ", validateAudience=" + validateAudience + "]";
	}
}
