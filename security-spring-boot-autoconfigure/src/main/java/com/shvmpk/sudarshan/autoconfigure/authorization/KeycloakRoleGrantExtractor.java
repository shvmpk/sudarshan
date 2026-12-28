package com.shvmpk.sudarshan.autoconfigure.authorization;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;
import com.shvmpk.sudarshan.authorization.rbac.RoleGrant;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.keycloak.jwt.KeycloakClaimNames;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Resolves RBAC role grants with realm/client provenance from a validated Keycloak JWT
 * for roles already accepted into the authenticated {@link AuthenticationContext}.
 *
 * <p>
 * Only roles present in the authentication context are granted: JWT claims restore
 * provenance for realm roles and configured clients' client roles, while flat roles not
 * present in those claims are treated as configured roles. Roles from unconfigured
 * clients and malformed claim entries are ignored.
 * </p>
 */
public final class KeycloakRoleGrantExtractor {

	private final Set<String> clientIds;

	public KeycloakRoleGrantExtractor(Collection<String> clientIds) {
		Objects.requireNonNull(clientIds, "clientIds must not be null");
		Set<String> copy = new LinkedHashSet<>();
		for (String clientId : clientIds) {
			if (clientId != null && !clientId.isBlank()) {
				copy.add(clientId.trim());
			}
		}
		if (copy.isEmpty()) {
			throw new SudarshanConfigurationException(
					"RBAC role extraction requires at least one configured Keycloak client identifier");
		}
		this.clientIds = Collections.unmodifiableSet(copy);
	}

	/**
	 * Resolves trusted role grants for the authenticated principal.
	 * @param principal authenticated principal context
	 * @param jwt validated JWT supplying role provenance
	 * @return immutable role grants
	 */
	public Set<RoleGrant> resolve(AuthenticationContext principal, Jwt jwt) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(jwt, "jwt must not be null");
		Map<String, Object> claims = jwt.getClaims();
		Set<String> realmRoles = extractRealmRoles(claims);
		Map<String, Set<String>> clientRoles = extractClientRoles(claims);

		Set<RoleGrant> grants = new LinkedHashSet<>();
		for (String role : principal.roles()) {
			boolean matched = false;
			if (realmRoles.contains(role)) {
				grants.add(RoleGrant.realm(role));
				matched = true;
			}
			for (String clientId : this.clientIds) {
				if (clientRoles.getOrDefault(clientId, Set.of()).contains(role)) {
					grants.add(RoleGrant.client(clientId, role));
					matched = true;
				}
			}
			if (!matched) {
				grants.add(RoleGrant.configured(role));
			}
		}
		return Collections.unmodifiableSet(grants);
	}

	private static Set<String> extractRealmRoles(Map<String, Object> claims) {
		Object realmAccess = claims.get(KeycloakClaimNames.REALM_ACCESS);
		if (realmAccess instanceof Map<?, ?> realmMap) {
			return extractRoles(realmMap.get(KeycloakClaimNames.ROLES));
		}
		return Set.of();
	}

	private Map<String, Set<String>> extractClientRoles(Map<String, Object> claims) {
		Object resourceAccess = claims.get(KeycloakClaimNames.RESOURCE_ACCESS);
		if (!(resourceAccess instanceof Map<?, ?> resourceMap)) {
			return Map.of();
		}
		Map<String, Set<String>> result = new LinkedHashMap<>();
		for (String clientId : this.clientIds) {
			Object clientAccess = resourceMap.get(clientId);
			if (clientAccess instanceof Map<?, ?> clientMap) {
				Set<String> roles = extractRoles(clientMap.get(KeycloakClaimNames.ROLES));
				if (!roles.isEmpty()) {
					result.put(clientId, roles);
				}
			}
		}
		return result;
	}

	private static Set<String> extractRoles(Object value) {
		if (!(value instanceof Collection<?> collection)) {
			return Set.of();
		}
		Set<String> roles = new LinkedHashSet<>();
		for (Object item : collection) {
			if (item instanceof String text && !text.isBlank()) {
				roles.add(text.trim());
			}
		}
		return roles;
	}

}
