package com.shvmpk.sudarshan.keycloak.jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authentication.jwt.JwtRoleConverter;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Extracts realm roles from {@code realm_access.roles} and client roles from
 * {@code resource_access.<configured-client-id>.roles} of a validated Keycloak JWT.
 *
 * <p>
 * Only roles for configured client identifiers are accepted from {@code resource_access};
 * roles for other clients never enter the identity context.
 * </p>
 */
public final class KeycloakRoleConverter implements JwtRoleConverter {

	private final Set<String> clientIds;

	public KeycloakRoleConverter(Collection<String> clientIds) {
		Objects.requireNonNull(clientIds, "clientIds must not be null");
		Set<String> copy = new LinkedHashSet<>();
		for (String clientId : clientIds) {
			if (clientId != null && !clientId.isBlank()) {
				copy.add(clientId.trim());
			}
		}
		if (copy.isEmpty()) {
			throw new IllegalArgumentException("at least one configured client id is required");
		}
		this.clientIds = Set.copyOf(copy);
	}

	@Override
	public Collection<String> convert(Jwt jwt) {
		Objects.requireNonNull(jwt, "jwt must not be null");
		List<String> roles = new ArrayList<>();
		Object realmAccess = jwt.getClaim(KeycloakClaimNames.REALM_ACCESS);
		if (realmAccess instanceof Map<?, ?> realmMap) {
			addRoles(roles, realmMap.get(KeycloakClaimNames.ROLES));
		}
		Object resourceAccess = jwt.getClaim(KeycloakClaimNames.RESOURCE_ACCESS);
		if (resourceAccess instanceof Map<?, ?> resourceMap) {
			for (String clientId : this.clientIds) {
				Object clientAccess = resourceMap.get(clientId);
				if (clientAccess instanceof Map<?, ?> clientMap) {
					addRoles(roles, clientMap.get(KeycloakClaimNames.ROLES));
				}
			}
		}
		return List.copyOf(new LinkedHashSet<>(roles));
	}

	private static void addRoles(List<String> target, Object value) {
		if (value instanceof Collection<?> collection) {
			for (Object role : collection) {
				if (role instanceof String text && !text.isBlank()) {
					target.add(text.trim());
				}
			}
		}
	}

}
