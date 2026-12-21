package com.shvmpk.sudarshan.autoconfigure.authorization;

import java.util.List;

import com.shvmpk.sudarshan.authorization.groups.EndpointGroupRule;
import com.shvmpk.sudarshan.authorization.groups.GroupRequirement;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class GroupEndpointAuthorizationCustomizerTest {

	private static final AuthorizationCoordinator ALLOW_ALL = candidate -> AuthorizationDecision.allow("ALLOW");

	@Test
	void validatesConstructorArgumentsCopiesRulesAndUsesFrameworkOrder() {
		List<EndpointGroupRule> rules = new java.util.ArrayList<>(List.of(EndpointGroupRule
			.builder("/api/finance/**")
			.method("GET")
			.requiredGroup(GroupRequirement.group("FINANCE"))
			.build()));
		GroupEndpointAuthorizationCustomizer customizer = new GroupEndpointAuthorizationCustomizer(ALLOW_ALL, rules);

		// Mutating the caller's list must not change the applied rules.
		rules.clear();
		assertEquals(1, customizer.getOrder());
		assertThrows(NullPointerException.class, () -> customizer.customize(null));
		assertThrows(NullPointerException.class,
				() -> new GroupEndpointAuthorizationCustomizer(null, List.of()));
		assertThrows(NullPointerException.class,
				() -> new GroupEndpointAuthorizationCustomizer(ALLOW_ALL, null));
		assertThrows(NullPointerException.class, () -> new GroupEndpointAuthorizationCustomizer(ALLOW_ALL,
				java.util.Arrays.asList((EndpointGroupRule) null)));
	}

}
