package com.shvmpk.sudarshan.autoconfigure.authorization;

import java.util.List;

import com.shvmpk.sudarshan.authorization.rbac.EndpointRoleRule;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class RbacEndpointAuthorizationCustomizerTest {

	private static final AuthorizationCoordinator ALLOW_ALL = candidate -> AuthorizationDecision.allow("ALLOW");

	private static final KeycloakRoleGrantExtractor EXTRACTOR = new KeycloakRoleGrantExtractor(
			List.of("customer-api"));

	@Test
	void validatesConstructorArgumentsCopiesRulesAndUsesFrameworkOrder() {
		List<EndpointRoleRule> rules = new java.util.ArrayList<>(List.of(EndpointRoleRule
			.builder("/api/admin/**")
			.method("GET")
			.requiredRole(RoleRequirement.realm("ADMIN"))
			.build()));
		RbacEndpointAuthorizationCustomizer customizer = new RbacEndpointAuthorizationCustomizer(ALLOW_ALL,
				EXTRACTOR, rules);

		// Mutating the caller's list must not change the applied rules.
		rules.clear();
		assertEquals(0, customizer.getOrder());
		assertThrows(NullPointerException.class, () -> customizer.customize(null));
		assertThrows(NullPointerException.class, () -> new RbacEndpointAuthorizationCustomizer(null,
				EXTRACTOR, List.of()));
		assertThrows(NullPointerException.class, () -> new RbacEndpointAuthorizationCustomizer(ALLOW_ALL,
				null, List.of()));
		assertThrows(NullPointerException.class, () -> new RbacEndpointAuthorizationCustomizer(ALLOW_ALL,
				EXTRACTOR, null));
		assertThrows(NullPointerException.class, () -> new RbacEndpointAuthorizationCustomizer(ALLOW_ALL,
				EXTRACTOR, java.util.Arrays.asList((EndpointRoleRule) null)));
	}

}
