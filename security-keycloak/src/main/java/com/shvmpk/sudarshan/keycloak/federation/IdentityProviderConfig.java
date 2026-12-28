package com.shvmpk.sudarshan.keycloak.federation;

import java.net.URI;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.core.internal.ImmutableData;

/**
 * Immutable metadata describing a Keycloak-brokered external identity provider. Contains
 * no secrets or client credentials.
 */
public record IdentityProviderConfig(String alias, IdentityProviderType type, String displayName,
		Optional<String> tenantId, Optional<String> expectedIssuer, boolean enabled, boolean accountLinkingAllowed,
		Map<String, String> claimMappings) {

	public IdentityProviderConfig {
		alias = ImmutableData.requireToken(alias, "alias", 128);
		type = Objects.requireNonNull(type, "type must not be null");
		displayName = ImmutableData.requireText(displayName, "displayName", 255);
		tenantId = ImmutableData.requireOptionalText(Objects.requireNonNull(tenantId, "tenantId must not be null"),
				"tenantId", 255);
		expectedIssuer = ImmutableData.requireOptionalText(
				Objects.requireNonNull(expectedIssuer, "expectedIssuer must not be null"), "expectedIssuer", 512);
		if (expectedIssuer.isPresent() && (type == IdentityProviderType.OIDC || type == IdentityProviderType.GOOGLE
				|| type == IdentityProviderType.MICROSOFT_ENTRA_ID)) {
			URI uri = URI.create(expectedIssuer.get());
			if (!uri.isAbsolute() || uri.getRawUserInfo() != null) {
				throw new IllegalArgumentException("expectedIssuer must be an absolute URI without credentials");
			}
		}
		Objects.requireNonNull(claimMappings, "claimMappings must not be null");
		claimMappings = Map.copyOf(claimMappings);
	}

}
