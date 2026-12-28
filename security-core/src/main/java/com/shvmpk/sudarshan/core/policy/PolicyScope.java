package com.shvmpk.sudarshan.core.policy;

import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Tenant and application scope of a policy.
 *
 * <p>
 * An empty tenant and application identifies a global policy. Policies can be scoped to a
 * tenant, an application, or both.
 * </p>
 *
 * @param tenantId optional tenant scope
 * @param applicationId optional application scope
 */
public record PolicyScope(Optional<String> tenantId, Optional<String> applicationId) {

	public PolicyScope {
		tenantId = ImmutableData.requireOptionalText(Objects.requireNonNull(tenantId, "tenantId must not be null"),
				"tenantId", 255);
		applicationId = ImmutableData.requireOptionalText(
				Objects.requireNonNull(applicationId, "applicationId must not be null"), "applicationId", 255);
	}

	public static PolicyScope global() {
		return new PolicyScope(Optional.empty(), Optional.empty());
	}

	public static PolicyScope tenant(String tenantId) {
		return new PolicyScope(Optional.of(Objects.requireNonNull(tenantId, "tenantId must not be null")),
				Optional.empty());
	}

	public static PolicyScope application(String applicationId) {
		return new PolicyScope(Optional.empty(),
				Optional.of(Objects.requireNonNull(applicationId, "applicationId must not be null")));
	}

	public static PolicyScope tenantApplication(String tenantId, String applicationId) {
		return new PolicyScope(Optional.of(Objects.requireNonNull(tenantId, "tenantId must not be null")),
				Optional.of(Objects.requireNonNull(applicationId, "applicationId must not be null")));
	}
}
