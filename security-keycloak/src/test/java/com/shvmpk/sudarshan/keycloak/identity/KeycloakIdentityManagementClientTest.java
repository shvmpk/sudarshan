package com.shvmpk.sudarshan.keycloak.identity;

import java.lang.reflect.Field;
import java.net.URI;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.AccountStatus;
import com.shvmpk.sudarshan.core.identity.GroupDefinition;
import com.shvmpk.sudarshan.core.identity.IdentityGroup;
import com.shvmpk.sudarshan.core.identity.IdentityRole;
import com.shvmpk.sudarshan.core.identity.IdentitySyncRequest;
import com.shvmpk.sudarshan.core.identity.IdentityUser;
import com.shvmpk.sudarshan.core.identity.RoleDefinition;
import com.shvmpk.sudarshan.core.identity.UserInviteRequest;
import com.shvmpk.sudarshan.core.identity.UserMetadata;
import com.shvmpk.sudarshan.core.identity.UserProfile;
import com.shvmpk.sudarshan.core.identity.UserRegistrationRequest;
import com.shvmpk.sudarshan.core.identity.UserSearchQuery;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakAdminStubServer.Req;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakAdminStubServer.Stub;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for the Keycloak Admin identity-management adapter using an
 * embedded HTTP stub. Verifies supported endpoint usage, URI encoding, field
 * preservation, error mapping, and secret/token redaction without a live
 * Keycloak container.
 */
class KeycloakIdentityManagementClientTest {

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private static final String ADMIN_PREFIX = "/admin/realms/" + KeycloakAdminStubServer.REALM;

	@Test
	void validatesConfigurationAndDoesNotExposeSecrets() {
		for (String invalid : List.of("", " ", "relative/path", "ftp://keycloak.example.test/admin",
				"https://keycloak.example.test/admin?x=1", "https://keycloak.example.test/admin#frag",
				"https://user:pass@keycloak.example.test/admin")) {
			assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(invalid,
					"https://keycloak.example.test", "realm", "client", "secret"));
		}
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(null,
				"https://keycloak.example.test", "realm", "client", "secret"));
		for (String invalidServer : List.of("", "keycloak.example.test", "ftp://keycloak.example.test",
				"https://keycloak.example.test?x=1", "https://keycloak.example.test#frag",
				"https://user:pass@keycloak.example.test")) {
			assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
					"https://keycloak.example.test/admin", invalidServer, "realm", "client", "secret"));
		}
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", " ", "client", "secret"));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "realm", " ", "secret"));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "realm", "client", " "));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "realm", "client", null));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "realm", "client",
				"bad\nsecret"));
		assertThrows(IllegalArgumentException.class, () -> new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "bad\nrealm", "client",
				"secret"));

		KeycloakIdentityManagementClient client = new KeycloakIdentityManagementClient(
				"https://keycloak.example.test/admin", "https://keycloak.example.test", "realm", "client",
				"super-secret-client-credential");
		assertEquals("KeycloakIdentityManagementClient[configured=true]", client.toString());
		assertFalse(client.toString().contains("super-secret"));
		assertFalse(client.toString().contains("keycloak.example.test"));
		assertNoLoggerFields(KeycloakIdentityManagementClient.class);
		assertNoLoggerFields(KeycloakAdminTransport.class);
	}

	@Test
	void registersUserWithClientCredentialsAndEncodedLocation() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			Map<String, ObjectNode> users = new LinkedHashMap<>();
			server.setHandler(request -> {
				if ("POST".equals(request.method()) && request.rawPath().equals(ADMIN_PREFIX + "/users")) {
					ObjectNode body = JSON.readTree(request.body()).asObject();
					assertEquals("alice", body.get("username").stringValue());
					assertEquals("alice@example.test", body.get("email").stringValue());
					assertEquals("Alice", body.get("firstName").stringValue());
					assertEquals("Example", body.get("lastName").stringValue());
					assertTrue(body.get("enabled").booleanValue());
					assertFalse(body.get("emailVerified").booleanValue());
					assertEquals(List.of("finance"), strings(body.get("attributes").get("department")));
					assertEquals(List.of("VERIFY_EMAIL"), strings(body.get("requiredActions")));
					assertEquals("application/json", request.contentType());
					ObjectNode created = userJson("user 1", "alice", "alice@example.test", "Alice", "Example",
							true, false, Map.of("department", List.of("finance")), Set.of("VERIFY_EMAIL"));
					users.put("user 1", created);
					return Stub.created(server.serverUrl() + ADMIN_PREFIX + "/users/user%201");
				}
				if ("GET".equals(request.method())
						&& request.rawPath().equals(ADMIN_PREFIX + "/users/user%201")) {
					return Stub.json(200, users.get("user 1").toString());
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});

			KeycloakIdentityManagementClient client = server.newClient();
			UserProfile profile = new UserProfile("alice", Optional.of("alice@example.test"),
					Optional.of("Alice"), Optional.of("Example"), false);
			UserMetadata metadata = new UserMetadata(Map.of("department", List.of("finance")),
					Set.of("VERIFY_EMAIL"));
			IdentityUser created = client.registerUser(new UserRegistrationRequest(profile, true, metadata));

			assertEquals("user 1", created.id());
			assertEquals(profile, created.profile());
			assertTrue(created.enabled());
			assertEquals(metadata, created.metadata());
			assertEquals(1, server.tokenRequests().size());
			Req tokenRequest = server.tokenRequests().get(0);
			assertTrue(tokenRequest.rawPath().endsWith(
					"/realms/" + KeycloakAdminStubServer.REALM + "/protocol/openid-connect/token"));
			String expectedBasic = Base64.getEncoder().encodeToString(
					(KeycloakAdminStubServer.CLIENT_ID + ":" + KeycloakAdminStubServer.CLIENT_SECRET)
						.getBytes(java.nio.charset.StandardCharsets.UTF_8));
			assertEquals("Basic " + expectedBasic, tokenRequest.authorization());
			assertTrue(tokenRequest.body().contains("grant_type=client_credentials"));
			assertFalse(tokenRequest.body().contains("scope"));
			assertEquals(2, server.adminRequests().size());
			assertEquals("Bearer admin-token-1", server.adminRequests().get(0).authorization());
			assertEquals("Bearer admin-token-1", server.adminRequests().get(1).authorization());

			// Cached token is reused for subsequent Admin API calls.
			assertTrue(client.findUserById("user 1").isPresent());
			assertEquals(1, server.tokenRequests().size());
		}
	}

	@Test
	void alwaysRefreshesRejectedTokenOnceAndFailsClosedWhenStillUnauthorized() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			AtomicInteger attempts = new AtomicInteger();
			server.setHandler(request -> {
				if (attempts.incrementAndGet() == 1) {
					return Stub.json(401, "{\"error\":\"invalid_token\",\"detail\":\"provider-body-secret\"}");
				}
				return Stub.json(200, userJson("u1", "alice", "alice@example.test", "Alice", "Example", true,
						true, Map.of(), Set.of()).toString());
			});

			KeycloakIdentityManagementClient client = server.newClient();
			IdentityUser user = client.findUserById("u1").orElseThrow();
			assertEquals("u1", user.id());
			assertEquals(2, server.tokenRequests().size());
			assertEquals(2, server.adminRequests().size());
			assertEquals("Bearer admin-token-1", server.adminRequests().get(0).authorization());
			assertEquals("Bearer admin-token-2", server.adminRequests().get(1).authorization());
		}

		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.json(401,
					"{\"error\":\"invalid_token\",\"detail\":\"provider-body-secret\"}"));
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.findUserById("u1"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
			assertSafeFailure(failure, "provider-body-secret", "admin-token");
			assertEquals(2, server.tokenRequests().size());
			assertEquals(2, server.adminRequests().size());
		}
	}

	@Test
	void mapsProviderStatusesAndNeverLeaksProviderErrorBodies() throws Exception {
		Map<Integer, SecurityErrorCode> expected = new LinkedHashMap<>();
		expected.put(400, SecurityErrorCode.VALIDATION_FAILED);
		expected.put(422, SecurityErrorCode.VALIDATION_FAILED);
		expected.put(403, SecurityErrorCode.FORBIDDEN);
		expected.put(404, SecurityErrorCode.NOT_FOUND);
		expected.put(409, SecurityErrorCode.CONFLICT);
		expected.put(429, SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		expected.put(500, SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		expected.put(503, SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		for (Map.Entry<Integer, SecurityErrorCode> entry : expected.entrySet()) {
			try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
				server.setHandler(request -> Stub.json(entry.getKey(),
						"{\"error\":\"provider-body-secret\",\"token\":\"leaked-token\"}"));
				KeycloakIdentityManagementClient client = server.newClient();
				SudarshanException failure = assertThrows(SudarshanException.class,
						() -> client.deleteUser("u1"), () -> "status " + entry.getKey());
				assertEquals(entry.getValue(), failure.errorCode(), () -> "status " + entry.getKey());
				assertSafeFailure(failure, "provider-body-secret", "leaked-token", "admin-token");
				assertEquals(entry.getValue().defaultMessage(), failure.getMessage());
			}
		}
	}

	@Test
	void tokenFailuresMapToIntegrationUnavailableWithoutLeakingCredentials() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setTokenFailure(401,
					"{\"error\":\"invalid_client\",\"client_secret\":\"provider-body-secret\"}");
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.findUserById("u1"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
			assertSafeFailure(failure, "provider-body-secret", KeycloakAdminStubServer.CLIENT_SECRET,
					KeycloakAdminStubServer.CLIENT_ID);
			assertTrue(server.adminRequests().isEmpty());
		}
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setTokenFailure(200, "{\"access_token\":\"only-access-token\"}");
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.findUserById("u1"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
			assertSafeFailure(failure, "only-access-token", KeycloakAdminStubServer.CLIENT_SECRET);
			assertTrue(server.adminRequests().isEmpty());
		}
	}

	@Test
	void unreachableProviderFailsClosedSafely() {
		KeycloakAdminStubServer server = new KeycloakAdminStubServer();
		KeycloakIdentityManagementClient client = server.newClient();
		server.close();
		SudarshanException failure = assertThrows(SudarshanException.class, () -> client.findUserById("u1"));
		assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
		assertSafeFailure(failure, KeycloakAdminStubServer.CLIENT_SECRET);
	}

	@Test
	void inviteUserEncodesQueryParametersAndSendsSortedActionArray() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			List<Req> invites = new ArrayList<>();
			server.setHandler(request -> {
				invites.add(request);
				return Stub.empty(204);
			});
			KeycloakIdentityManagementClient client = server.newClient();
			URI redirect = URI.create("https://app.example.test/callback?next=a%20b&x=1");
			UserInviteRequest request = new UserInviteRequest(Set.of("VERIFY_EMAIL", "UPDATE_PASSWORD"),
					Optional.of(redirect), Optional.of("web client"));
			client.inviteUser("user/1", request);

			assertEquals(1, invites.size());
			Req invite = invites.get(0);
			assertEquals("PUT", invite.method());
			assertEquals(ADMIN_PREFIX + "/users/user%2F1/execute-actions-email", invite.rawPath());
			assertEquals("web client", invite.queryParam("client_id"));
			assertEquals(redirect.toString(), invite.queryParam("redirect_uri"));
			assertFalse(invite.rawQuery().contains(redirect.toString()),
					"redirect URI must be percent-encoded inside the query string");
			assertEquals("application/json", invite.contentType());
			assertEquals(List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), strings(JSON.readTree(invite.body())));

			List<Req> second = new ArrayList<>();
			server.setHandler(req -> {
				second.add(req);
				return Stub.empty(204);
			});
			client.inviteUser("u2", UserInviteRequest.defaults());
			assertEquals(ADMIN_PREFIX + "/users/u2/execute-actions-email", second.get(0).rawPath());
			assertTrue(second.get(0).rawQuery() == null || second.get(0).rawQuery().isEmpty());
			assertEquals(List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"),
					strings(JSON.readTree(second.get(0).body())));

			assertThrows(IllegalArgumentException.class, () -> client.inviteUser(" ", UserInviteRequest.defaults()));
			assertThrows(NullPointerException.class, () -> client.inviteUser("u1", null));
			server.setHandler(req -> Stub.json(404, "{\"error\":\"not-found\"}"));
			SudarshanException notFound = assertThrows(SudarshanException.class,
					() -> client.inviteUser("user/1", request));
			assertEquals(SecurityErrorCode.NOT_FOUND, notFound.errorCode());
		}
	}

	@Test
	void looksUpAndSearchesUsers() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			AtomicReference<Req> lastSearch = new AtomicReference<>();
			ObjectNode alice = userJson("u1", "alice", "alice@example.test", "Alice", "Example", true, true,
					Map.of("department", List.of("finance")), Set.of("VERIFY_EMAIL"));
			server.setHandler(request -> {
				if (request.rawPath().equals(ADMIN_PREFIX + "/users/user%2Fone%20two")) {
					if ("GET".equals(request.method())) {
						return Stub.json(200, userJson("user/one two", "alice", "alice@example.test", "Alice",
								"Example", true, true, Map.of(), Set.of()).toString());
					}
				}
				if (request.rawPath().equals(ADMIN_PREFIX + "/users/u1")) {
					return Stub.json(200, alice.toString());
				}
				if (request.rawPath().equals(ADMIN_PREFIX + "/users") && "GET".equals(request.method())) {
					lastSearch.set(request);
					if (request.queryParam("first") == null) {
						String username = request.queryParam("username");
						if ("alice".equals(username)) {
							ArrayNode array = JSON.createArrayNode();
							ObjectNode brief = JSON.createObjectNode();
							brief.put("id", "u1");
							brief.put("username", "ALICE");
							array.add(brief);
							return Stub.json(200, array.toString());
						}
						if ("other".equals(username)) {
							ArrayNode array = JSON.createArrayNode();
							ObjectNode brief = JSON.createObjectNode();
							brief.put("id", "u2");
							brief.put("username", "bob");
							array.add(brief);
							return Stub.json(200, array.toString());
						}
						return Stub.json(200, "[]");
					}
					ArrayNode array = JSON.createArrayNode();
					array.add(alice);
					array.add(userJson("u2", "bob", "bob@example.test", "Bob", "Builder", false, false,
							Map.of("team", List.of("platform")), Set.of()));
					return Stub.json(200, array.toString());
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});
			KeycloakIdentityManagementClient client = server.newClient();

			IdentityUser byId = client.findUserById("user/one two").orElseThrow();
			assertEquals("user/one two", byId.id());
			assertTrue(client.findUserById("missing").isEmpty());

			IdentityUser byUsername = client.findUserByUsername("alice").orElseThrow();
			assertEquals("u1", byUsername.id());
			assertEquals("alice", byUsername.profile().username());
			assertEquals(Map.of("department", List.of("finance")), byUsername.metadata().attributes());
			assertEquals("alice", lastSearch.get().queryParam("username"));
			assertEquals("true", lastSearch.get().queryParam("exact"));
			assertEquals("false", lastSearch.get().queryParam("briefRepresentation"));
			assertEquals("2", lastSearch.get().queryParam("max"));
			assertTrue(client.findUserByUsername("other").isEmpty());
			assertTrue(client.findUserByUsername("nobody").isEmpty());

			UserSearchQuery query = UserSearchQuery.builder()
				.username("alice")
				.email("alice@example.test")
				.search("search")
				.enabled(false)
				.exact(true)
				.firstResult(5)
				.maxResults(10)
				.build();
			List<IdentityUser> results = client.searchUsers(query);
			assertEquals(2, results.size());
			assertEquals("u1", results.get(0).id());
			assertEquals("bob", results.get(1).profile().username());
			assertFalse(results.get(1).enabled());
			assertThrows(UnsupportedOperationException.class, () -> results.add(byId));
			assertEquals("alice", lastSearch.get().queryParam("username"));
			assertEquals("alice@example.test", lastSearch.get().queryParam("email"));
			assertEquals("search", lastSearch.get().queryParam("search"));
			assertEquals("false", lastSearch.get().queryParam("enabled"));
			assertEquals("true", lastSearch.get().queryParam("exact"));
			assertEquals("5", lastSearch.get().queryParam("first"));
			assertEquals("10", lastSearch.get().queryParam("max"));
			assertEquals("false", lastSearch.get().queryParam("briefRepresentation"));

			assertEquals(2, client.searchUsers(UserSearchQuery.all()).size());
			assertEquals("false", lastSearch.get().queryParam("exact"));
			assertEquals("0", lastSearch.get().queryParam("first"));
			assertEquals("100", lastSearch.get().queryParam("max"));
			assertTrue(lastSearch.get().queryParam("username") == null);
			assertThrows(NullPointerException.class, () -> client.searchUsers(null));
		}
	}

	@Test
	void updatesProfileAndActivationWhilePreservingMetadata() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			AtomicReference<ObjectNode> stored = new AtomicReference<>(userJson("u1", "alice",
					"old@example.test", "Alice", "Old", false, false,
					Map.of("department", List.of("finance")), Set.of("UPDATE_PASSWORD")));
			AtomicInteger updates = new AtomicInteger();
			server.setHandler(request -> {
				if ("GET".equals(request.method()) && request.rawPath().equals(ADMIN_PREFIX + "/users/u1")) {
					return Stub.json(200, stored.get().toString());
				}
				if ("PUT".equals(request.method()) && request.rawPath().equals(ADMIN_PREFIX + "/users/u1")) {
					stored.set(JSON.readTree(request.body()).asObject());
					updates.incrementAndGet();
					return Stub.empty(204);
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});

			KeycloakIdentityManagementClient client = server.newClient();
			UserProfile updatedProfile = new UserProfile("alice", Optional.empty(), Optional.of("Alicia"),
					Optional.empty(), true);
			UserProfile result = client.updateUserProfile("u1", updatedProfile);
			assertEquals(updatedProfile, result);
			assertEquals(1, updates.get());
			ObjectNode persisted = stored.get();
			assertFalse(persisted.has("email"));
			assertFalse(persisted.has("lastName"));
			assertEquals("Alicia", persisted.get("firstName").stringValue());
			assertTrue(persisted.get("emailVerified").booleanValue());
			assertFalse(persisted.get("enabled").booleanValue());
			assertEquals(List.of("finance"), strings(persisted.get("attributes").get("department")));
			assertEquals(List.of("UPDATE_PASSWORD"), strings(persisted.get("requiredActions")));

			client.activateUser("u1");
			assertTrue(stored.get().get("enabled").booleanValue());
			assertEquals("Alicia", stored.get().get("firstName").stringValue());
			assertEquals(List.of("finance"), strings(stored.get().get("attributes").get("department")));
			client.deactivateUser("u1");
			assertFalse(stored.get().get("enabled").booleanValue());
			assertEquals("Alicia", stored.get().get("firstName").stringValue());

			assertEquals(updatedProfile, client.getUserProfile("u1"));
			SudarshanException missing = assertThrows(SudarshanException.class,
					() -> client.getUserProfile("missing"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missing.errorCode());
			assertThrows(IllegalArgumentException.class, () -> client.updateUserProfile(" ", updatedProfile));
			assertThrows(NullPointerException.class, () -> client.updateUserProfile("u1", null));
		}
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.json(200, userJson("u1", "alice", null, null, null, true,
					true, Map.of(), Set.of()).toString()));
			KeycloakIdentityManagementClient client = server.newClient();
			assertEquals(Optional.empty(), client.getUserProfile("u1").email());
			assertEquals(Optional.empty(), client.getUserProfile("u1").lastName());
		}
	}

	@Test
	void readsAndReplacesMetadataAndAccountStatus() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			AtomicReference<ObjectNode> stored = new AtomicReference<>(userJson("u1", "alice",
					"alice@example.test", "Alice", "Example", true, false,
					Map.of("department", List.of("finance")), Set.of("UPDATE_PASSWORD")));
			server.setHandler(request -> {
				if ("GET".equals(request.method()) && request.rawPath().equals(ADMIN_PREFIX + "/users/u1")) {
					return Stub.json(200, stored.get().toString());
				}
				if ("PUT".equals(request.method()) && request.rawPath().equals(ADMIN_PREFIX + "/users/u1")) {
					stored.set(JSON.readTree(request.body()).asObject());
					return Stub.empty(204);
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});
			KeycloakIdentityManagementClient client = server.newClient();
			UserMetadata original = client.getUserMetadata("u1");
			assertEquals(Map.of("department", List.of("finance")), original.attributes());
			assertEquals(Set.of("UPDATE_PASSWORD"), original.requiredActions());

			AccountStatus status = client.getAccountStatus("u1");
			assertEquals("u1", status.userId());
			assertEquals("alice", status.username());
			assertTrue(status.enabled());
			assertFalse(status.emailVerified());
			assertEquals(Set.of("UPDATE_PASSWORD"), status.requiredActions());

			UserMetadata replacement = new UserMetadata(Map.of("costCenter", List.of("cc-1")),
					Set.of("VERIFY_EMAIL"));
			assertEquals(replacement, client.updateUserMetadata("u1", replacement));
			ObjectNode persisted = stored.get();
			assertEquals(Map.of("costCenter", List.of("cc-1")), attributes(persisted.get("attributes")));
			assertEquals(List.of("VERIFY_EMAIL"), strings(persisted.get("requiredActions")));
			assertEquals("alice", persisted.get("username").stringValue());
			assertEquals("alice@example.test", persisted.get("email").stringValue());
			assertTrue(persisted.get("enabled").booleanValue());

			client.updateUserMetadata("u1", UserMetadata.empty());
			assertEquals(Map.of(), attributes(stored.get().get("attributes")));
			assertEquals(List.of(), strings(stored.get().get("requiredActions")));
			assertEquals("alice@example.test", stored.get().get("email").stringValue());

			SudarshanException missing = assertThrows(SudarshanException.class,
					() -> client.getUserMetadata("missing"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missing.errorCode());
			assertThrows(IllegalArgumentException.class, () -> client.getAccountStatus(" "));
			assertThrows(NullPointerException.class, () -> client.updateUserMetadata("u1", null));
		}

		for (String malformed : List.of(
				"{\"id\":\"u1\",\"username\":\"alice\",\"attributes\":{\"k\":\"not-array\"}}",
				"{\"id\":\"u1\",\"username\":\"alice\",\"attributes\":{\"k\":[1]}}",
				"{\"id\":\"u1\",\"username\":\"alice\",\"requiredActions\":\"NOPE\"}",
				"{\"id\":\"u1\",\"username\":\"alice\",\"enabled\":\"yes\"}",
				"not-json")) {
			try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
				server.setHandler(request -> Stub.json(200, malformed));
				KeycloakIdentityManagementClient client = server.newClient();
				SudarshanException failure = assertThrows(SudarshanException.class,
						() -> client.findUserById("u1"), malformed);
				assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
				assertSafeFailure(failure, "not-json", "alice");
			}
		}
	}

	@Test
	void managesRealmAndClientRolesAndAssignments() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			List<Req> requests = new ArrayList<>();
			AtomicReference<ObjectNode> realmRole = new AtomicReference<>();
			AtomicReference<ObjectNode> clientRole = new AtomicReference<>();
			server.setHandler(request -> {
				requests.add(request);
				String path = request.decodedPath();
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/roles/REPORT_VIEWER")) {
					ObjectNode role = realmRole.get();
					return role == null ? Stub.json(404, "{}") : Stub.json(200, role.toString());
				}
				if ("POST".equals(request.method()) && path.equals(ADMIN_PREFIX + "/roles")) {
					ObjectNode body = JSON.readTree(request.body()).asObject();
					assertEquals("REPORT_VIEWER", body.get("name").stringValue());
					assertEquals("Reads reports", body.get("description").stringValue());
					ObjectNode stored = JSON.createObjectNode();
					stored.put("id", "realm-role-id");
					stored.put("name", "REPORT_VIEWER");
					realmRole.set(stored);
					return Stub.created(server.serverUrl() + ADMIN_PREFIX + "/roles/REPORT_VIEWER");
				}
				if ("DELETE".equals(request.method()) && path.equals(ADMIN_PREFIX + "/roles/REPORT_VIEWER")) {
					realmRole.set(null);
					return Stub.empty(204);
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/clients")
						&& "reports-api".equals(request.queryParam("clientId"))) {
					return Stub.json(200, "[{\"id\":\"client-uuid-1\",\"clientId\":\"reports-api\"}]");
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/clients")
						&& "missing".equals(request.queryParam("clientId"))) {
					return Stub.json(200, "[]");
				}
				if ("POST".equals(request.method()) && path.equals(ADMIN_PREFIX + "/clients/client-uuid-1/roles")) {
					ObjectNode body = JSON.readTree(request.body()).asObject();
					assertEquals("VIEW_REPORT", body.get("name").stringValue());
					ObjectNode stored = JSON.createObjectNode();
					stored.put("id", "client-role-id");
					stored.put("name", "VIEW_REPORT");
					clientRole.set(stored);
					return Stub.created(server.serverUrl() + ADMIN_PREFIX
							+ "/clients/client-uuid-1/roles/VIEW_REPORT");
				}
				if ("GET".equals(request.method())
						&& path.equals(ADMIN_PREFIX + "/clients/client-uuid-1/roles/VIEW_REPORT")) {
					ObjectNode role = clientRole.get();
					return role == null ? Stub.json(404, "{}") : Stub.json(200, role.toString());
				}
				if ("DELETE".equals(request.method())
						&& path.equals(ADMIN_PREFIX + "/clients/client-uuid-1/roles/VIEW_REPORT")) {
					clientRole.set(null);
					return Stub.empty(204);
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/u1/role-mappings")) {
					return Stub.json(200, """
							{"realmMappings":[{"id":"realm-role-id","name":"REPORT_VIEWER"}],
							 "clientMappings":{
							   "reports-api":{"id":"client-uuid-1","client":"reports-api",
							     "mappings":[{"id":"client-role-id","name":"VIEW_REPORT"}]},
							   "empty-client":{"id":"c2","client":"empty-client","mappings":null}}}
							""");
				}
				if (path.startsWith(ADMIN_PREFIX + "/users/u1/role-mappings/realm")) {
					return Stub.empty(204);
				}
				if (path.equals(ADMIN_PREFIX + "/users/u1/role-mappings/clients/client-uuid-1")) {
					return Stub.empty(204);
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});
			KeycloakIdentityManagementClient client = server.newClient();

			IdentityRole createdRealmRole = client.createRealmRole(
					new RoleDefinition("REPORT_VIEWER", Optional.of("Reads reports")));
			assertEquals("realm-role-id", createdRealmRole.id());
			assertEquals("REPORT_VIEWER", createdRealmRole.name());
			assertFalse(createdRealmRole.isClientRole());
			assertEquals(Optional.of(createdRealmRole), client.findRealmRole("REPORT_VIEWER"));

			IdentityRole createdClientRole = client.createClientRole("reports-api",
					new RoleDefinition("VIEW_REPORT"));
			assertEquals("client-role-id", createdClientRole.id());
			assertTrue(createdClientRole.isClientRole());
			assertEquals(Optional.of("reports-api"), createdClientRole.clientId());
			assertEquals(Optional.of(createdClientRole), client.findClientRole("reports-api", "VIEW_REPORT"));
			assertTrue(client.findClientRole("missing", "VIEW_REPORT").isEmpty());
			assertTrue(client.findClientRole("reports-api", "ABSENT").isEmpty());

			client.assignRealmRole("u1", "REPORT_VIEWER");
			client.removeRealmRole("u1", "REPORT_VIEWER");
			client.assignClientRole("u1", "reports-api", "VIEW_REPORT");
			client.removeClientRole("u1", "reports-api", "VIEW_REPORT");

			List<Req> assignments = requests.stream()
				.filter(r -> r.decodedPath().contains("/role-mappings/"))
				.toList();
			assertEquals(4, assignments.size());
			assertEquals("POST", assignments.get(0).method());
			assertEquals(ADMIN_PREFIX + "/users/u1/role-mappings/realm", assignments.get(0).rawPath());
			assertEquals("[{\"id\":\"realm-role-id\",\"name\":\"REPORT_VIEWER\"}]", assignments.get(0).body());
			assertEquals("DELETE", assignments.get(1).method());
			assertEquals(assignments.get(0).body(), assignments.get(1).body());
			assertEquals("POST", assignments.get(2).method());
			assertEquals(ADMIN_PREFIX + "/users/u1/role-mappings/clients/client-uuid-1",
					assignments.get(2).rawPath());
			assertEquals("[{\"id\":\"client-role-id\",\"name\":\"VIEW_REPORT\"}]", assignments.get(2).body());
			assertEquals("DELETE", assignments.get(3).method());
			assertEquals(assignments.get(2).body(), assignments.get(3).body());

			List<IdentityRole> assigned = client.getUserRoles("u1");
			assertEquals(List.of(createdRealmRole, createdClientRole), assigned);
			assertThrows(UnsupportedOperationException.class, () -> assigned.add(createdRealmRole));

			client.deleteClientRole("reports-api", "VIEW_REPORT");
			assertTrue(client.findClientRole("reports-api", "VIEW_REPORT").isEmpty());
			client.deleteRealmRole("REPORT_VIEWER");
			assertTrue(client.findRealmRole("REPORT_VIEWER").isEmpty());

			SudarshanException missingRole = assertThrows(SudarshanException.class,
					() -> client.assignRealmRole("u1", "ABSENT_ROLE"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingRole.errorCode());
			SudarshanException missingClient = assertThrows(SudarshanException.class,
					() -> client.assignClientRole("u1", "missing", "VIEW_REPORT"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingClient.errorCode());
			SudarshanException missingRealmDelete = assertThrows(SudarshanException.class,
					() -> client.deleteRealmRole("ABSENT_ROLE"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missingRealmDelete.errorCode());
			assertThrows(IllegalArgumentException.class,
					() -> client.createClientRole(" ", new RoleDefinition("role")));
			assertThrows(NullPointerException.class, () -> client.createRealmRole(null));
		}
	}

	@Test
	void managesGroupsAndMembershipsWithEncodedPaths() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			List<Req> requests = new ArrayList<>();
			AtomicBoolean groupDeleted = new AtomicBoolean();
			server.setHandler(request -> {
				requests.add(request);
				String path = request.rawPath();
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/u1/groups")) {
					return Stub.json(200, """
							[{"id":"group-1","name":"engineering","path":"/engineering"},
							 {"id":"group-2","name":"platform team","path":"/engineering/platform team"}]
							""");
				}
				if ("POST".equals(request.method()) && path.equals(ADMIN_PREFIX + "/groups")) {
					assertEquals("{\"name\":\"engineering\"}", request.body());
					return Stub.created(server.serverUrl() + ADMIN_PREFIX + "/groups/group-1");
				}
				if ("POST".equals(request.method())
						&& path.equals(ADMIN_PREFIX + "/groups/parent%2F1/children")) {
					assertEquals("{\"name\":\"platform team\"}", request.body());
					return Stub.created(server.serverUrl() + ADMIN_PREFIX + "/groups/group-2");
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/groups/group-1")) {
					return Stub.json(200, "{\"id\":\"group-1\",\"name\":\"engineering\",\"path\":\"/engineering\"}");
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/groups/group-2")) {
					return Stub.json(200,
							"{\"id\":\"group-2\",\"name\":\"platform team\",\"path\":\"/engineering/platform team\"}");
				}
				if ("GET".equals(request.method())
						&& path.equals(ADMIN_PREFIX + "/group-by-path/engineering/platform%20team")) {
					return Stub.json(200,
							"{\"id\":\"group-2\",\"name\":\"platform team\",\"path\":\"/engineering/platform team\"}");
				}
				if ("DELETE".equals(request.method()) && path.equals(ADMIN_PREFIX + "/groups/group-2")) {
					if (groupDeleted.getAndSet(true)) {
						return Stub.json(404, "{\"error\":\"not-found\"}");
					}
					return Stub.empty(204);
				}
				if (path.equals(ADMIN_PREFIX + "/users/u1/groups/group-2")) {
					return Stub.empty(204);
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});
			KeycloakIdentityManagementClient client = server.newClient();

			List<IdentityGroup> memberships = client.getUserGroups("u1");
			assertEquals(2, memberships.size());
			assertEquals(new IdentityGroup("group-1", "engineering", "/engineering"), memberships.get(0));
			assertEquals("/engineering/platform team", memberships.get(1).path());
			assertEquals("false", requests.get(0).queryParam("briefRepresentation"));

			IdentityGroup top = client.createGroup(new GroupDefinition("engineering"));
			assertEquals("group-1", top.id());
			assertEquals("/engineering", top.path());
			IdentityGroup nested = client.createGroup(
					new GroupDefinition("platform team", Optional.of("parent/1")));
			assertEquals("group-2", nested.id());
			assertEquals("/engineering/platform team", nested.path());
			assertEquals(Optional.of(nested), client.findGroupByPath("/engineering/platform team"));
			assertTrue(client.findGroupByPath("/missing").isEmpty());

			int beforeInvalid = server.adminRequests().size();
			for (String invalid : List.of("", " ", "engineering", "/", "/engineering/", "/a//b", "/a/./b",
					"/a/../b", "/a\\b")) {
				assertThrows(IllegalArgumentException.class, () -> client.findGroupByPath(invalid), invalid);
			}
			assertEquals(beforeInvalid, server.adminRequests().size(),
					"invalid group paths must fail before making provider calls");

			client.assignGroup("u1", "group-2");
			client.removeGroup("u1", "group-2");
			List<Req> membershipsCalls = requests.stream()
				.filter(r -> r.decodedPath().endsWith("/users/u1/groups/group-2"))
				.toList();
			assertEquals(2, membershipsCalls.size());
			assertEquals("PUT", membershipsCalls.get(0).method());
			assertEquals("DELETE", membershipsCalls.get(1).method());

			client.deleteGroup("group-2");
			SudarshanException missing = assertThrows(SudarshanException.class,
					() -> client.deleteGroup("group-2"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missing.errorCode());
			assertThrows(IllegalArgumentException.class, () -> client.deleteGroup(" "));
			assertThrows(NullPointerException.class, () -> client.createGroup(null));
		}

		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.json(200,
					"{\"id\":\"bad\",\"name\":\"bad\",\"path\":\"not-hierarchical\"}"));
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException malformed = assertThrows(SudarshanException.class,
					() -> client.findGroupByPath("/bad"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, malformed.errorCode());
		}
	}

	@Test
	void synchronizesExistingAndNewUsersAndDeletesUsers() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			AtomicReference<ObjectNode> stored = new AtomicReference<>(userJson("u1", "alice",
					"old@example.test", "Alice", "Old", true, false,
					Map.of("old", List.of("value")), Set.of("UPDATE_PASSWORD")));
			AtomicInteger posts = new AtomicInteger();
			List<Req> searchRequests = new ArrayList<>();
			server.setHandler(request -> {
				String path = request.decodedPath();
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users")) {
					searchRequests.add(request);
					if ("alice".equals(request.queryParam("username"))) {
						return Stub.json(200, "[{\"id\":\"u1\",\"username\":\"alice\"}]");
					}
					return Stub.json(200, "[]");
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/u1")) {
					return Stub.json(200, stored.get().toString());
				}
				if ("PUT".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/u1")) {
					stored.set(JSON.readTree(request.body()).asObject());
					return Stub.empty(204);
				}
				if ("POST".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users")) {
					posts.incrementAndGet();
					ObjectNode body = JSON.readTree(request.body()).asObject();
					JsonNode lastName = body.get("lastName");
					ObjectNode created = userJson("new-1", body.get("username").stringValue(),
							body.get("email").stringValue(), body.get("firstName").stringValue(),
							(lastName == null) ? null : lastName.stringValue(),
							body.get("enabled").booleanValue(), body.get("emailVerified").booleanValue(),
							attributes(body.get("attributes")),
							Set.copyOf(strings(body.get("requiredActions"))));
					stored.set(created);
					return Stub.created(server.serverUrl() + ADMIN_PREFIX + "/users/new-1");
				}
				if ("GET".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/new-1")) {
					return Stub.json(200, stored.get().toString());
				}
				if ("DELETE".equals(request.method()) && path.equals(ADMIN_PREFIX + "/users/new-1")) {
					if (stored.get() == null) {
						return Stub.json(404, "{\"error\":\"not-found\"}");
					}
					stored.set(null);
					return Stub.empty(204);
				}
				return Stub.json(404, "{\"error\":\"not-found\"}");
			});
			KeycloakIdentityManagementClient client = server.newClient();

			UserProfile updatedProfile = new UserProfile("alice", Optional.of("new@example.test"),
					Optional.of("Alicia"), Optional.of("Example"), true);
			UserMetadata updatedMetadata = new UserMetadata(Map.of("department", List.of("audit")),
					Set.of("VERIFY_EMAIL"));
			IdentityUser updated = client.syncUser(new IdentitySyncRequest(updatedProfile, false, updatedMetadata));
			assertEquals("u1", updated.id());
			assertEquals(updatedProfile, updated.profile());
			assertFalse(updated.enabled());
			assertEquals(updatedMetadata, updated.metadata());
			assertEquals(0, posts.get());
			ObjectNode persisted = stored.get();
			assertEquals("new@example.test", persisted.get("email").stringValue());
			assertFalse(persisted.get("enabled").booleanValue());
			assertEquals(Map.of("department", List.of("audit")), attributes(persisted.get("attributes")));
			assertEquals(List.of("VERIFY_EMAIL"), strings(persisted.get("requiredActions")));

			UserProfile newProfile = new UserProfile("bob", Optional.of("bob@example.test"),
					Optional.of("Bob"), Optional.empty(), false);
			UserMetadata newMetadata = new UserMetadata(Map.of("team", List.of("platform")), Set.of());
			IdentityUser created = client.syncUser(
					new IdentitySyncRequest(newProfile, true, newMetadata));
			assertEquals("new-1", created.id());
			assertEquals(newProfile, created.profile());
			assertTrue(created.enabled());
			assertEquals(newMetadata, created.metadata());
			assertEquals(1, posts.get());

			client.deleteUser("new-1");
			SudarshanException missing = assertThrows(SudarshanException.class,
					() -> client.deleteUser("new-1"));
			assertEquals(SecurityErrorCode.NOT_FOUND, missing.errorCode());
			assertThrows(IllegalArgumentException.class, () -> client.deleteUser(" "));
			assertThrows(NullPointerException.class, () -> client.syncUser(null));
			assertEquals(1, server.tokenRequests().size(), "token must stay cached across operations");
		}
	}

	@Test
	void rejectsMissingLocationAndMalformedSuccessfulResponses() throws Exception {
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.empty(201));
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.registerUser(UserRegistrationRequest.of(UserProfile.of("alice"))));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
		}
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> new Stub(201, null, Map.of("Location", "not a uri with spaces")));
			KeycloakIdentityManagementClient client = server.newClient();
			assertThrows(SudarshanException.class,
					() -> client.registerUser(UserRegistrationRequest.of(UserProfile.of("alice"))));
		}
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.json(200, "{\"id\":\"u1\"}"));
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.findUserById("u1"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
			assertSafeFailure(failure, "u1");
		}
		try (KeycloakAdminStubServer server = new KeycloakAdminStubServer()) {
			server.setHandler(request -> Stub.empty(200));
			KeycloakIdentityManagementClient client = server.newClient();
			SudarshanException failure = assertThrows(SudarshanException.class,
					() -> client.findUserById("u1"));
			assertEquals(SecurityErrorCode.INTEGRATION_UNAVAILABLE, failure.errorCode());
		}
	}

	private static ObjectNode userJson(String id, String username, String email, String firstName,
			String lastName, boolean enabled, boolean emailVerified, Map<String, List<String>> attributes,
			Set<String> requiredActions) {
		ObjectNode user = JSON.createObjectNode();
		user.put("id", id);
		user.put("username", username);
		if (email != null) {
			user.put("email", email);
		}
		if (firstName != null) {
			user.put("firstName", firstName);
		}
		if (lastName != null) {
			user.put("lastName", lastName);
		}
		user.put("enabled", enabled);
		user.put("emailVerified", emailVerified);
		ObjectNode attributeNode = JSON.createObjectNode();
		for (Map.Entry<String, List<String>> entry : attributes.entrySet()) {
			ArrayNode values = JSON.createArrayNode();
			entry.getValue().forEach(values::add);
			attributeNode.set(entry.getKey(), values);
		}
		user.set("attributes", attributeNode);
		ArrayNode actions = JSON.createArrayNode();
		requiredActions.forEach(actions::add);
		user.set("requiredActions", actions);
		return user;
	}

	private static List<String> strings(JsonNode node) {
		assertNotNull(node, "expected JSON array");
		assertTrue(node.isArray(), "expected JSON array but was " + node);
		List<String> values = new ArrayList<>();
		for (JsonNode element : node) {
			values.add(element.stringValue());
		}
		return values;
	}

	private static Map<String, List<String>> attributes(JsonNode node) {
		assertNotNull(node, "expected attributes object");
		assertTrue(node.isObject(), "expected attributes object but was " + node);
		Map<String, List<String>> attributes = new LinkedHashMap<>();
		for (Map.Entry<String, JsonNode> entry : node.properties()) {
			attributes.put(entry.getKey(), strings(entry.getValue()));
		}
		return attributes;
	}

	private static void assertSafeFailure(SudarshanException failure, String... secrets) {
		assertEquals(failure.errorCode().defaultMessage(), failure.getMessage());
		for (Throwable current = failure; current != null; current = current.getCause()) {
			for (String secret : secrets) {
				assertFalse(String.valueOf(current.getMessage()).contains(secret),
						() -> "exception leaked sensitive fragment '" + secret + "'");
				assertFalse(String.valueOf(current).contains(secret),
						() -> "exception leaked sensitive fragment '" + secret + "'");
			}
		}
	}

	private static void assertNoLoggerFields(Class<?> type) {
		for (Field field : type.getDeclaredFields()) {
			String fieldType = field.getType().getName();
			assertFalse(fieldType.contains("Logger"), () -> type.getName() + " must not declare loggers");
		}
	}

}
