package com.shvmpk.sudarshan.core.identity;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies immutable identity-management models, local validation, defensive
 * copies, and redacted rendering.
 */
class IdentityModelsTest {

	@Test
	void profileAndRequestsRedactSensitiveValues() {
		UserProfile profile = new UserProfile("alice-secret", Optional.of("alice@example.test"),
				Optional.of("Alice"), Optional.of("Example"), true);
		assertFalse(profile.toString().contains("alice-secret"));
		assertFalse(profile.toString().contains("alice@example.test"));
		assertFalse(profile.toString().contains("Alice"));
		assertFalse(profile.toString().contains("Example"));
		assertTrue(profile.toString().contains("emailPresent=true"));
		assertTrue(profile.toString().contains("emailVerified=true"));

		UserRegistrationRequest registration = new UserRegistrationRequest(profile, true,
				new UserMetadata(Map.of("department", List.of("finance-secret")), Set.of("VERIFY_EMAIL")));
		assertFalse(registration.toString().contains("finance-secret"));
		assertFalse(registration.toString().contains("alice-secret"));
		assertTrue(registration.toString().contains("UserProfile"));

		UserInviteRequest invite = new UserInviteRequest(Set.of("UPDATE_PASSWORD"),
				Optional.of(URI.create("https://app.example.test/callback")), Optional.of("web-client"));
		assertFalse(invite.toString().contains("app.example.test"));
		assertFalse(invite.toString().contains("web-client"));
		assertTrue(invite.toString().contains("actions=1"));
		assertTrue(invite.toString().contains("redirectUriConfigured=true"));

		IdentitySyncRequest sync = new IdentitySyncRequest(profile, false,
				new UserMetadata(Map.of("cost-center", List.of("cc-123")), Set.of()));
		assertFalse(sync.toString().contains("cc-123"));
		assertFalse(sync.toString().contains("alice@example.test"));

		IdentityUser user = new IdentityUser("user-id-123", profile, false,
				new UserMetadata(Map.of("ssn", List.of("123-45-6789")), Set.of()));
		assertFalse(user.toString().contains("user-id-123"));
		assertFalse(user.toString().contains("123-45-6789"));
		assertFalse(user.toString().contains("alice@example.test"));

		AccountStatus status = new AccountStatus("user-id-123", "alice-secret", true, false,
				Set.of("UPDATE_PASSWORD"));
		assertFalse(status.toString().contains("user-id-123"));
		assertFalse(status.toString().contains("alice-secret"));
		assertTrue(status.toString().contains("requiredActions=1"));

		IdentityRole realmRole = IdentityRole.realm("role-id", "CUSTOM_ROLE");
		assertFalse(realmRole.toString().contains("role-id"));
		assertTrue(realmRole.toString().contains("name=CUSTOM_ROLE"));
		assertTrue(realmRole.toString().contains("clientId=realm"));
		assertFalse(realmRole.isClientRole());

		IdentityRole clientRole = IdentityRole.client("role-id", "READ_REPORTS", "reports-api");
		assertTrue(clientRole.isClientRole());
		assertTrue(clientRole.toString().contains("clientId=reports-api"));

		GroupDefinition groupDefinition = new GroupDefinition("engineering", Optional.of("parent-id"));
		assertFalse(groupDefinition.toString().contains("parent-id"));
		assertTrue(groupDefinition.toString().contains("parentConfigured=true"));

		IdentityGroup group = new IdentityGroup("group-id", "engineering", "/org/engineering");
		assertFalse(group.toString().contains("group-id"));
		assertTrue(group.toString().contains("path=/org/engineering"));

		RoleDefinition roleDefinition = new RoleDefinition("REPORT_READER", Optional.of("Reads reports"));
		assertFalse(roleDefinition.toString().contains("Reads reports"));
		assertTrue(roleDefinition.toString().contains("descriptionConfigured=true"));
	}

	@Test
	void metadataDefensivelyCopiesCollections() {
		Map<String, List<String>> attributes = new HashMap<>();
		List<String> values = new ArrayList<>(List.of("alpha"));
		attributes.put("department", values);
		Set<String> actions = new java.util.HashSet<>(Set.of("VERIFY_EMAIL"));

		UserMetadata metadata = new UserMetadata(attributes, actions);
		values.add("beta");
		attributes.put("injected", List.of("value"));
		actions.add("UPDATE_PASSWORD");

		assertEquals(List.of("alpha"), metadata.attributes().get("department"));
		assertFalse(metadata.attributes().containsKey("injected"));
		assertEquals(Set.of("VERIFY_EMAIL"), metadata.requiredActions());
		assertThrows(UnsupportedOperationException.class,
				() -> metadata.attributes().put("x", List.of("y")));
		assertThrows(UnsupportedOperationException.class,
				() -> metadata.attributes().get("department").add("gamma"));
		assertThrows(UnsupportedOperationException.class, () -> metadata.requiredActions().add("x"));
		assertTrue(UserMetadata.empty().attributes().isEmpty());
		assertEquals(Set.of(), UserMetadata.empty().requiredActions());
	}

	@Test
	void rejectsInvalidModelInputs() {
		assertThrows(NullPointerException.class, () -> new UserProfile(null, Optional.empty(), Optional.empty(),
				Optional.empty(), false));
		assertThrows(IllegalArgumentException.class, () -> new UserProfile("   ", Optional.empty(),
				Optional.empty(), Optional.empty(), false));
		assertThrows(IllegalArgumentException.class, () -> new UserProfile("alice\n", Optional.empty(),
				Optional.empty(), Optional.empty(), false));
		assertThrows(NullPointerException.class, () -> new UserProfile("alice", null, Optional.empty(),
				Optional.empty(), false));
		assertThrows(IllegalArgumentException.class, () -> new UserProfile("alice", Optional.of("  "),
				Optional.empty(), Optional.empty(), false));
		assertThrows(NullPointerException.class, () -> new UserRegistrationRequest(null, true,
				UserMetadata.empty()));
		assertThrows(NullPointerException.class, () -> new UserRegistrationRequest(UserProfile.of("alice"), true,
				null));
		assertThrows(NullPointerException.class, () -> new IdentityUser("id", null, true, UserMetadata.empty()));
		assertThrows(IllegalArgumentException.class, () -> new AccountStatus("", "alice", true, true, Set.of()));
		assertThrows(IllegalArgumentException.class, () -> new AccountStatus("id", "alice", true, true,
				Set.of("bad action")));
		assertThrows(IllegalArgumentException.class, () -> new IdentityRole("", "role", Optional.empty()));
		assertThrows(IllegalArgumentException.class, () -> IdentityRole.client("id", "role", " "));
	}

	@Test
	void validatesInviteRequestRedirectAndActions() {
		assertThrows(IllegalArgumentException.class, () -> new UserInviteRequest(Set.of()));
		assertThrows(IllegalArgumentException.class, () -> new UserInviteRequest(Set.of("UPDATE_PASSWORD"),
				Optional.of(URI.create("https://app.example.test/callback")), Optional.empty()));
		assertThrows(IllegalArgumentException.class, () -> new UserInviteRequest(Set.of("UPDATE_PASSWORD"),
				Optional.of(URI.create("ftp://app.example.test/callback")), Optional.of("client")));
		assertThrows(IllegalArgumentException.class, () -> new UserInviteRequest(Set.of("UPDATE_PASSWORD"),
				Optional.of(URI.create("https://user:pass@app.example.test/callback")), Optional.of("client")));
		assertThrows(IllegalArgumentException.class, () -> new UserInviteRequest(Set.of("UPDATE_PASSWORD"),
				Optional.of(URI.create("https://app.example.test/callback#fragment")), Optional.of("client")));
		assertThrows(NullPointerException.class, () -> new UserInviteRequest(null));

		UserInviteRequest defaults = UserInviteRequest.defaults();
		assertEquals(UserInviteRequest.DEFAULT_ACTIONS, defaults.actions());
		assertTrue(defaults.redirectUri().isEmpty());
		assertTrue(defaults.clientId().isEmpty());
		assertThrows(UnsupportedOperationException.class, () -> defaults.actions().add("CONFIGURE_TOTP"));
	}

	@Test
	void validatesMetadataAndAttributes() {
		assertThrows(NullPointerException.class, () -> new UserMetadata(null, Set.of()));
		assertThrows(NullPointerException.class, () -> new UserMetadata(Map.of(), null));
		Map<String, List<String>> invalidKey = new LinkedHashMap<>();
		invalidKey.put("bad\nkey", List.of("value"));
		assertThrows(IllegalArgumentException.class, () -> new UserMetadata(invalidKey, Set.of()));
		assertThrows(IllegalArgumentException.class,
				() -> new UserMetadata(Map.of("key", List.of("bad\u0000value")), Set.of()));
		assertThrows(NullPointerException.class, () -> {
			Map<String, List<String>> nullValue = new HashMap<>();
			nullValue.put("key", null);
			new UserMetadata(nullValue, Set.of());
		});
		assertThrows(IllegalArgumentException.class,
				() -> new UserMetadata(Map.of("key", List.of("x".repeat(4097))), Set.of()));
		assertThrows(IllegalArgumentException.class,
				() -> new UserMetadata(Map.of(), Set.of("invalid action")));
	}

	@Test
	void validatesGroupNamesAndPaths() {
		assertThrows(IllegalArgumentException.class, () -> new GroupDefinition("parent/child"));
		assertThrows(IllegalArgumentException.class, () -> new GroupDefinition("parent\\child"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "parent/child", "/parent"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "group"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "/"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "/parent/"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "//parent/child"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "/parent/../child"));
		assertThrows(IllegalArgumentException.class, () -> new IdentityGroup("id", "group", "/parent/./child"));

		IdentityGroup nested = new IdentityGroup("id", "child", "/parent/child");
		assertEquals("/parent/child", nested.path());
	}

	@Test
	void searchQueryBuildsBoundedCriteria() {
		UserSearchQuery query = UserSearchQuery.builder()
			.username("alice")
			.email("alice@example.test")
			.search("alice")
			.enabled(false)
			.exact(true)
			.firstResult(5)
			.maxResults(25)
			.build();
		assertEquals(Optional.of("alice"), query.username());
		assertEquals(Optional.of("alice@example.test"), query.email());
		assertEquals(Optional.of("alice"), query.search());
		assertEquals(Optional.of(false), query.enabled());
		assertTrue(query.exact());
		assertEquals(5, query.firstResult());
		assertEquals(25, query.maxResults());
		assertFalse(query.toString().contains("alice"));
		assertTrue(query.toString().contains("filters=4"));

		UserSearchQuery defaults = UserSearchQuery.all();
		assertTrue(defaults.username().isEmpty());
		assertTrue(defaults.email().isEmpty());
		assertTrue(defaults.search().isEmpty());
		assertTrue(defaults.enabled().isEmpty());
		assertFalse(defaults.exact());
		assertEquals(0, defaults.firstResult());
		assertEquals(100, defaults.maxResults());

		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder().firstResult(-1));
		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder().maxResults(0));
		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder().maxResults(1001));
		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder().username(" "));
		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder().email("a".repeat(321)));
		assertThrows(IllegalArgumentException.class, () -> UserSearchQuery.builder()
			.search("line\nbreak"));
	}

}
