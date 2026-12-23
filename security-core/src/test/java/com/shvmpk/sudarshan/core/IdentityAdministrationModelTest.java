package com.shvmpk.sudarshan.core;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationOperation;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies identity administration operation identifiers, audit labels, and
 * immutable explicit authorization requirement models.
 */
class IdentityAdministrationModelTest {

	@Test
	void operationsExposeUniqueAuditActionsAndAreaCategories() {
		IdentityAdministrationOperation[] operations = IdentityAdministrationOperation.values();
		assertEquals(31, operations.length);
		Set<String> actions = new HashSet<>();
		for (IdentityAdministrationOperation operation : operations) {
			assertTrue(actions.add(operation.auditAction()), () -> "duplicate action for " + operation);
			assertEquals("IDENTITY_" + operation.name(), operation.auditAction());
			AuditCategory expected = operation.name().startsWith("USER_") ? AuditCategory.USER
					: operation.name().startsWith("ROLE_") ? AuditCategory.ROLE : AuditCategory.GROUP;
			assertEquals(expected, operation.auditCategory());
		}
	}

	@Test
	void permissionRequirementValidatesFreezesAndSupportsFactoryAndResolver() {
		Resource resource = Resource.of("identity-administration");
		Action action = Action.of("MANAGE");
		Permission permission = Permission.of("IDENTITY_ADMIN");

		IdentityAdministrationPermissionRequirement requirement = IdentityAdministrationPermissionRequirement
			.of(resource, action, permission);
		assertEquals(resource, requirement.resource());
		assertEquals(action, requirement.action());
		assertEquals(Set.of(permission), requirement.requiredPermissions());

		List<Permission> mutable = new ArrayList<>();
		mutable.add(permission);
		IdentityAdministrationPermissionRequirement copied = new IdentityAdministrationPermissionRequirement(
				resource, action, mutable);
		mutable.add(Permission.of("OTHER"));
		assertEquals(Set.of(permission), copied.requiredPermissions());
		assertThrows(UnsupportedOperationException.class,
				() -> copied.requiredPermissions().add(Permission.of("OTHER")));

		assertThrows(NullPointerException.class,
				() -> new IdentityAdministrationPermissionRequirement(null, action, List.of(permission)));
		assertThrows(NullPointerException.class,
				() -> new IdentityAdministrationPermissionRequirement(resource, null, List.of(permission)));
		assertThrows(IllegalArgumentException.class,
				() -> new IdentityAdministrationPermissionRequirement(resource, action, List.of()));
		assertThrows(NullPointerException.class,
				() -> IdentityAdministrationPermissionRequirement.of(resource, action, (Permission[]) null));

		IdentityAdministrationPermissionResolver resolver = operation -> requirement;
		assertEquals(requirement, resolver.resolve(IdentityAdministrationOperation.USER_SEARCH));
	}

}
