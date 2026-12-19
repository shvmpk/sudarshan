package com.shvmpk.sudarshan.autoconfigure.validation;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the annotation-usage requirement message scaffold.
 */
class AuthorizationAnnotationRequirementsTest {

	@Test
	void fillsTemplateWithAnnotationFeatureAndBackingProperty() {
		String message = AuthorizationAnnotationRequirements.requiredMessage("RequirePermission",
				"OrderService.create", "permissions",
				"enterprise.security.authorization.permissions.enabled");

		assertEquals("Authorization annotation RequirePermission on OrderService.create requires feature permissions "
				+ "(enterprise.security.authorization.permissions.enabled=true), "
				+ "enterprise.security.authorization.annotations.enabled=true, and "
				+ "enterprise.security.authorization.enabled=true", message);
		assertTrue(message.contains("enterprise.security.authorization.annotations.enabled=true"));
		assertFalse(message.contains("{"));
	}

}
