package com.shvmpk.sudarshan.integration;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.AccountStatus;
import com.shvmpk.sudarshan.core.identity.GroupDefinition;
import com.shvmpk.sudarshan.core.identity.IdentityGroup;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.core.identity.IdentityRole;
import com.shvmpk.sudarshan.core.identity.IdentitySyncRequest;
import com.shvmpk.sudarshan.core.identity.IdentityUser;
import com.shvmpk.sudarshan.core.identity.RoleDefinition;
import com.shvmpk.sudarshan.core.identity.UserInviteRequest;
import com.shvmpk.sudarshan.core.identity.UserMetadata;
import com.shvmpk.sudarshan.core.identity.UserProfile;
import com.shvmpk.sudarshan.core.identity.UserRegistrationRequest;
import com.shvmpk.sudarshan.core.identity.UserSearchQuery;
import com.shvmpk.sudarshan.integration.support.MiniSmtpServer;
import com.shvmpk.sudarshan.integration.support.MiniSmtpServer.CapturedMail;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakIdentityManagementClient;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end lifecycle verification of {@link KeycloakIdentityManagementClient}
 * against Keycloak 26.8.3 using a dedicated realm fixture and service-account
 * admin client, including optional SMTP delivery for invitation emails.
 */
@Tag("integration")
@Testcontainers
class KeycloakIdentityManagementIT {

	private static final String REALM = "identity-management-realm";

	private static final String ADMIN_CLIENT_ID = "identity-admin";

	private static final String ADMIN_CLIENT_SECRET = "test-only-identity-admin-secret";

	private static final String API_CLIENT_ID = "identity-api";

	private static final URI REDIRECT_URI = URI.create("http://127.0.0.1:18080/callback");

	private static final MiniSmtpServer SMTP = MiniSmtpServer.start();

	private static final String RENDERED_REALM_FIXTURE = renderRealmFixture();

	@Container
	static final KeycloakContainer KEYCLOAK = new KeycloakContainer(PinnedImages.KEYCLOAK)
		.withAccessToHost(true)
		.withCopyToContainer(Transferable.of(RENDERED_REALM_FIXTURE, 0644),
				"/opt/keycloak/data/import/identity-management-realm-realm.json")
		.withStartupTimeout(Duration.ofMinutes(3));

	@AfterAll
	static void stopSmtpServer() {
		SMTP.close();
	}

	@Test
	void registrationLookupProfileMetadataStatusAndActivationLifecycleWorks() {
		IdentityManagementClient client = adminClient();
		String username = "charlie-lifecycle";
		UserProfile initialProfile = new UserProfile(username, Optional.of("charlie@example.test"),
				Optional.of("Charlie"), Optional.of("Lifecycle"), false);
		UserMetadata initialMetadata = new UserMetadata(
				Map.of("department", List.of("platform"), "region", List.of("eu", "us")),
				Set.of("UPDATE_PASSWORD"));

		IdentityUser registered = client.registerUser(
				new UserRegistrationRequest(initialProfile, true, initialMetadata));
		assertFalse(registered.id().isBlank());
		assertEquals(initialProfile, registered.profile());
		assertTrue(registered.enabled());
		assertEquals(initialMetadata, registered.metadata());

		assertEquals(Optional.of(registered), client.findUserById(registered.id()));
		assertEquals(Optional.of(registered), client.findUserByUsername(username));
		assertEquals(Optional.empty(), client.findUserById("missing-user-id"));
		assertEquals(Optional.empty(), client.findUserByUsername("missing-username"));
		assertEquals(List.of(registered),
				client.searchUsers(UserSearchQuery.builder().username(username).exact(true).build()));
		assertTrue(client.searchUsers(UserSearchQuery.builder().username("missing-username").exact(true).build())
			.isEmpty());

		UserProfile updatedProfile = new UserProfile(username, Optional.of("charlie.updated@example.test"),
				Optional.of("Charles"), Optional.empty(), true);
		assertEquals(updatedProfile, client.updateUserProfile(registered.id(), updatedProfile));
		IdentityUser afterProfileUpdate = client.findUserById(registered.id()).orElseThrow();
		assertEquals(updatedProfile, afterProfileUpdate.profile());
		assertTrue(afterProfileUpdate.enabled());
		assertEquals(initialMetadata, afterProfileUpdate.metadata());

		UserMetadata updatedMetadata = new UserMetadata(
				Map.of("department", List.of("identity"), "tier", List.of("gold")),
				Set.of("VERIFY_EMAIL"));
		assertEquals(updatedMetadata, client.updateUserMetadata(registered.id(), updatedMetadata));
		IdentityUser afterMetadataUpdate = client.findUserById(registered.id()).orElseThrow();
		assertEquals(updatedProfile, afterMetadataUpdate.profile());
		assertTrue(afterMetadataUpdate.enabled());
		assertEquals(updatedMetadata, afterMetadataUpdate.metadata());

		AccountStatus status = client.getAccountStatus(registered.id());
		assertEquals(registered.id(), status.userId());
		assertEquals(username, status.username());
		assertTrue(status.enabled());
		assertTrue(status.emailVerified());
		assertEquals(Set.of("VERIFY_EMAIL"), status.requiredActions());

		client.deactivateUser(registered.id());
		assertFalse(client.getAccountStatus(registered.id()).enabled());
		assertEquals(updatedMetadata, client.getUserMetadata(registered.id()));
		client.activateUser(registered.id());
		assertTrue(client.getAccountStatus(registered.id()).enabled());

		SudarshanException conflict = assertThrows(SudarshanException.class,
				() -> client.registerUser(new UserRegistrationRequest(
						new UserProfile(username, Optional.empty(), Optional.empty(), Optional.empty(), false),
						true)));
		assertEquals(SecurityErrorCode.CONFLICT, conflict.errorCode());

		client.deleteUser(registered.id());
		assertEquals(Optional.empty(), client.findUserById(registered.id()));
		SudarshanException notFound = assertThrows(SudarshanException.class,
				() -> client.getUserProfile(registered.id()));
		assertEquals(SecurityErrorCode.NOT_FOUND, notFound.errorCode());
		SudarshanException missingDelete = assertThrows(SudarshanException.class,
				() -> client.deleteUser(registered.id()));
		assertEquals(SecurityErrorCode.NOT_FOUND, missingDelete.errorCode());
	}

	@Test
	void invitationSendsRequiredActionsEmailThroughConfiguredSmtp() throws Exception {
		IdentityManagementClient client = adminClient();
		String username = "dana-invite";
		IdentityUser user = client.registerUser(new UserRegistrationRequest(
				new UserProfile(username, Optional.of("dana@example.test"), Optional.of("Dana"),
						Optional.of("Invite"), true),
				true));
		try {
			SMTP.clear();
			client.inviteUser(user.id(), new UserInviteRequest(
					Set.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), Optional.of(REDIRECT_URI),
					Optional.of(API_CLIENT_ID)));
			CapturedMail mail = SMTP.awaitMessage(Duration.ofSeconds(30));
			assertEquals("noreply@identity.example.test", mail.sender());
			assertEquals(List.of("dana@example.test"), mail.recipients());
			assertFalse(mail.data().isBlank());
			String lower = mail.data().toLowerCase(Locale.ROOT);
			assertTrue(lower.contains("update") || lower.contains("verify") || lower.contains("required"),
					"invitation email did not contain expected required-action text");
		}
		finally {
			client.deleteUser(user.id());
		}
	}

	@Test
	void roleAndGroupAdministrationAssignsAndRemovesCorrectly() {
		IdentityManagementClient client = adminClient();
		IdentityUser fixtureUser = client.findUserByUsername("alice").orElseThrow();
		assertEquals(Optional.of("alice@example.test"), fixtureUser.profile().email());
		assertEquals(List.of("platform"), fixtureUser.metadata().attributes().get("department"));
		assertTrue(client.getUserGroups(fixtureUser.id()).stream()
			.anyMatch(group -> "/platform".equals(group.path())));

		String username = "erin-roles";
		IdentityUser user = client.registerUser(new UserRegistrationRequest(
				new UserProfile(username, Optional.of("erin@example.test"), Optional.of("Erin"),
						Optional.of("Roles"), true),
				true));
		try {
			String realmRoleName = "it-realm-role";
			IdentityRole realmRole = client.createRealmRole(
					new RoleDefinition(realmRoleName, Optional.of("Integration realm role")));
			assertFalse(realmRole.id().isBlank());
			assertEquals(realmRoleName, realmRole.name());
			assertTrue(realmRole.clientId().isEmpty());
			assertEquals(Optional.of(realmRole), client.findRealmRole(realmRoleName));
			assertEquals(Optional.empty(), client.findRealmRole("it-missing-role"));

			client.assignRealmRole(user.id(), realmRoleName);
			assertTrue(client.getUserRoles(user.id()).contains(IdentityRole.realm(realmRole.id(), realmRoleName)));
			client.removeRealmRole(user.id(), realmRoleName);
			assertFalse(client.getUserRoles(user.id()).contains(IdentityRole.realm(realmRole.id(), realmRoleName)));
			SudarshanException missingRealmRole = assertThrows(SudarshanException.class,
					() -> client.assignRealmRole(user.id(), "it-missing-role"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingRealmRole.errorCode());
			client.deleteRealmRole(realmRoleName);
			assertEquals(Optional.empty(), client.findRealmRole(realmRoleName));
			SudarshanException missingRealmRoleDelete = assertThrows(SudarshanException.class,
					() -> client.deleteRealmRole(realmRoleName));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingRealmRoleDelete.errorCode());

			String clientRoleName = "it-client-role";
			IdentityRole clientRole = client.createClientRole(API_CLIENT_ID,
					new RoleDefinition(clientRoleName, Optional.of("Integration client role")));
			assertFalse(clientRole.id().isBlank());
			assertEquals(clientRoleName, clientRole.name());
			assertEquals(Optional.of(API_CLIENT_ID), clientRole.clientId());
			assertEquals(Optional.of(clientRole), client.findClientRole(API_CLIENT_ID, clientRoleName));
			assertEquals(Optional.empty(), client.findClientRole(API_CLIENT_ID, "it-missing-role"));
			assertEquals(Optional.empty(), client.findClientRole("missing-client", clientRoleName));

			client.assignClientRole(user.id(), API_CLIENT_ID, clientRoleName);
			assertTrue(client.getUserRoles(user.id()).contains(clientRole));
			client.removeClientRole(user.id(), API_CLIENT_ID, clientRoleName);
			assertFalse(client.getUserRoles(user.id()).contains(clientRole));
			SudarshanException missingClientRole = assertThrows(SudarshanException.class,
					() -> client.assignClientRole(user.id(), API_CLIENT_ID, "it-missing-role"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingClientRole.errorCode());
			client.deleteClientRole(API_CLIENT_ID, clientRoleName);
			assertEquals(Optional.empty(), client.findClientRole(API_CLIENT_ID, clientRoleName));

			String topName = "it-top-group";
			String childName = "it-child-group";
			IdentityGroup top = client.createGroup(new GroupDefinition(topName));
			assertFalse(top.id().isBlank());
			assertEquals(topName, top.name());
			assertEquals("/" + topName, top.path());
			IdentityGroup child = client.createGroup(new GroupDefinition(childName, Optional.of(top.id())));
			assertEquals(childName, child.name());
			assertEquals("/" + topName + "/" + childName, child.path());
			assertEquals(Optional.of(top), client.findGroupByPath("/" + topName));
			assertEquals(Optional.of(child), client.findGroupByPath("/" + topName + "/" + childName));
			assertEquals(Optional.empty(), client.findGroupByPath("/" + topName + "/missing-group"));

			IdentityGroup platform = client.findGroupByPath("/platform").orElseThrow();
			client.assignGroup(user.id(), top.id());
			client.assignGroup(user.id(), child.id());
			client.assignGroup(user.id(), platform.id());
			assertEquals(Set.of(top.path(), child.path(), platform.path()), paths(client.getUserGroups(user.id())));
			client.removeGroup(user.id(), child.id());
			assertEquals(Set.of(top.path(), platform.path()), paths(client.getUserGroups(user.id())));
			client.deleteGroup(child.id());
			assertEquals(Optional.empty(), client.findGroupByPath("/" + topName + "/" + childName));
			client.deleteGroup(top.id());
			assertEquals(Optional.empty(), client.findGroupByPath("/" + topName));
		}
		finally {
			client.deleteUser(user.id());
		}
	}

	@Test
	void synchronizationCreatesAndUpdatesUsersIdempotently() {
		IdentityManagementClient client = adminClient();
		String username = "frank-sync";
		UserProfile initialProfile = new UserProfile(username, Optional.of("frank@example.test"),
				Optional.of("Frank"), Optional.of("Sync"), false);
		UserMetadata initialMetadata = new UserMetadata(Map.of("source", List.of("hr")),
				Set.of("VERIFY_EMAIL"));
		IdentityUser created = client.syncUser(new IdentitySyncRequest(initialProfile, true, initialMetadata));
		try {
			assertEquals(initialProfile, created.profile());
			assertTrue(created.enabled());
			assertEquals(initialMetadata, created.metadata());

			UserProfile updatedProfile = new UserProfile(username, Optional.of("frank.updated@example.test"),
					Optional.of("Franklin"), Optional.empty(), true);
			UserMetadata updatedMetadata = new UserMetadata(
					Map.of("source", List.of("hr"), "sync", List.of("v2")), Set.of());
			IdentityUser updated = client.syncUser(
					new IdentitySyncRequest(updatedProfile, false, updatedMetadata));
			assertEquals(created.id(), updated.id());
			assertEquals(updatedProfile, updated.profile());
			assertFalse(updated.enabled());
			assertEquals(updatedMetadata, updated.metadata());
			assertEquals(Optional.of(updated), client.findUserByUsername(username));
			assertEquals(List.of(updated), client.searchUsers(
					UserSearchQuery.builder().username(username).exact(true).build()));

			client.syncUser(new IdentitySyncRequest(updatedProfile, true, updatedMetadata));
			assertTrue(client.getAccountStatus(created.id()).enabled());
			assertEquals(1, client.searchUsers(
					UserSearchQuery.builder().username(username).exact(true).build()).size());
		}
		finally {
			client.deleteUser(created.id());
		}
	}

	@Test
	void authenticationFailureFailsClosedWithoutExposingSecretsOrTokens() {
		String wrongSecret = "wrong-test-only-admin-secret";
		IdentityManagementClient client = new KeycloakIdentityManagementClient(
				KEYCLOAK.getAuthServerUrl() + "/admin", KEYCLOAK.getAuthServerUrl(), REALM,
				ADMIN_CLIENT_ID, wrongSecret);
		SudarshanException failure = assertThrows(SudarshanException.class,
				() -> client.findUserById("any-user"));
		assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
		assertFalse(String.valueOf(failure.getMessage()).contains(wrongSecret));
		for (Throwable current = failure; current != null; current = current.getCause()) {
			String rendered = String.valueOf(current);
			assertFalse(rendered.contains(wrongSecret));
			assertFalse(rendered.contains(ADMIN_CLIENT_SECRET));
			assertFalse(rendered.contains(ADMIN_CLIENT_ID));
		}
		assertFalse(client.toString().contains(wrongSecret));
		assertFalse(client.toString().contains(KEYCLOAK.getAuthServerUrl()));
	}

	private static IdentityManagementClient adminClient() {
		String authServerUrl = KEYCLOAK.getAuthServerUrl();
		return new KeycloakIdentityManagementClient(authServerUrl + "/admin", authServerUrl, REALM,
				ADMIN_CLIENT_ID, ADMIN_CLIENT_SECRET);
	}

	private static Set<String> paths(List<IdentityGroup> groups) {
		return groups.stream().map(IdentityGroup::path).collect(Collectors.toSet());
	}

	private static String renderRealmFixture() {
		org.testcontainers.Testcontainers.exposeHostPorts(SMTP.port());
		try (InputStream stream = KeycloakIdentityManagementIT.class
			.getResourceAsStream("/keycloak/identity-management-realm-realm.json")) {
			if (stream == null) {
				throw new IllegalStateException("Missing identity management realm fixture");
			}
			String template = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
			return template.replace("__SMTP_PORT__", Integer.toString(SMTP.port()));
		}
		catch (IOException ex) {
			throw new UncheckedIOException("Unable to read identity management realm fixture", ex);
		}
	}

}
