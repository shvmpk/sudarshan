package com.shvmpk.sudarshan.keycloak.mfa;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Configurable MFA / step-up requirement matched by tenant, application, user, group,
 * role, or authentication context (e.g. path prefix or action label).
 *
 * <p>
 * No cryptographic MFA logic is implemented here; enforcement relies solely on trusted
 * Keycloak-issued {@code acr}, {@code amr}, and {@code auth_time} claims.
 * </p>
 */
public record MfaPolicyRule(String ruleId, Optional<String> tenantId, Optional<String> applicationId,
		Optional<String> userId, Optional<String> group, Optional<String> role, Optional<String> contextPrefix,
		Set<String> requiredAcrValues, Set<String> requiredAmrValues, Optional<Duration> maxAuthAge) {

	public MfaPolicyRule {
		ruleId = ImmutableData.requireText(ruleId, "ruleId", 128);
		tenantId = ImmutableData.requireOptionalText(Objects.requireNonNull(tenantId, "tenantId must not be null"),
				"tenantId", 255);
		applicationId = ImmutableData.requireOptionalText(
				Objects.requireNonNull(applicationId, "applicationId must not be null"), "applicationId", 255);
		userId = ImmutableData.requireOptionalText(Objects.requireNonNull(userId, "userId must not be null"), "userId",
				512);
		group = ImmutableData.requireOptionalText(Objects.requireNonNull(group, "group must not be null"), "group",
				255);
		role = ImmutableData.requireOptionalText(Objects.requireNonNull(role, "role must not be null"), "role", 255);
		contextPrefix = ImmutableData.requireOptionalText(
				Objects.requireNonNull(contextPrefix, "contextPrefix must not be null"), "contextPrefix", 512);
		requiredAcrValues = ImmutableData.freezeStringSet(requiredAcrValues, "requiredAcrValues", 128);
		requiredAmrValues = ImmutableData.freezeStringSet(requiredAmrValues, "requiredAmrValues", 64);
		maxAuthAge = Objects.requireNonNull(maxAuthAge, "maxAuthAge must not be null");
		if (maxAuthAge.isPresent() && (maxAuthAge.get().isZero() || maxAuthAge.get().isNegative())) {
			throw new IllegalArgumentException("maxAuthAge must be positive");
		}
		if (requiredAcrValues.isEmpty() && requiredAmrValues.isEmpty() && maxAuthAge.isEmpty()) {
			throw new IllegalArgumentException("MFA rule must require ACR, AMR, or maxAuthAge");
		}
	}

}
