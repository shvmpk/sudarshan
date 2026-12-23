package com.shvmpk.sudarshan.autoconfigure;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityGroupAdminController;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityRoleAdminController;
import com.shvmpk.sudarshan.autoconfigure.identity.web.IdentityUserAdminController;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionRequirement;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationPermissionResolver;
import com.shvmpk.sudarshan.core.identity.IdentityGroup;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.core.identity.IdentityRole;
import com.shvmpk.sudarshan.core.identity.IdentitySyncRequest;
import com.shvmpk.sudarshan.core.identity.IdentityUser;
import com.shvmpk.sudarshan.core.identity.UserInviteRequest;
import com.shvmpk.sudarshan.core.identity.UserMetadata;
import com.shvmpk.sudarshan.core.identity.UserProfile;
import com.shvmpk.sudarshan.core.identity.UserRegistrationRequest;
import com.shvmpk.sudarshan.core.identity.UserSearchQuery;
import com.shvmpk.sudarshan.authorization.permissions.PermissionDefinition;
import com.shvmpk.sudarshan.authorization.permissions.PermissionRegistry;
import com.shvmpk.sudarshan.authorization.rbac.PermissionGrantSource;
import com.shvmpk.sudarshan.exceptions.CorrelationIdContext;
import com.shvmpk.sudarshan.exceptions.CorrelationIdFilter;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.validation.autoconfigure.ValidationAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

/**
 * Verifies secured identity administration endpoints: permission enforcement,
 * anonymous and non-admin denial, input validation, safe provider errors,
 * audit publishing, application overrides, and disabled-feature absence.
 */
class SudarshanIdentityAdministrationApiTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private static final String DEFAULT_ISSUER = "https://keycloak.example.test/realms/demo";

	private static final String ADMIN_TOKEN = "identity-admin";

	private static final String VIEWER_TOKEN = "identity-viewer";

	private static final String ADMIN_PERMISSION = "IDENTITY_ADMIN";

	private final WebApplicationContextRunner contextRunner = baseRunner(TestJwtDecoderConfiguration.class,
			TestIdentityCoreConfiguration.class, TestRecordingAuditConfiguration.class,
			TestIdentityPermissionResolverConfiguration.class);

	@Test
	void adminCanManageIdentityUsersAndAuditEventsArePublished() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			configurePermissionDefinition(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
			RecordingAuditPublisher audit = context.getBean(RecordingAuditPublisher.class);
			MockMvc mvc = mockMvc(context);

			UserProfile profile = new UserProfile("alice", Optional.of("alice@example.test"), Optional.of("Alice"),
					Optional.of("Smith"), true);
			UserMetadata metadata = new UserMetadata(Map.of("department", List.of("engineering")),
					Set.of("VERIFY_EMAIL"));
			IdentityUser user = new IdentityUser("user-1", profile, true, metadata);
			IdentitySyncRequest syncRequest = new IdentitySyncRequest(profile, true, metadata);
			when(client.registerUser(any())).thenReturn(user);
			when(client.findUserById("user-1")).thenReturn(Optional.of(user));
			when(client.findUserByUsername("alice")).thenReturn(Optional.of(user));
			when(client.searchUsers(any())).thenReturn(List.of(user));
			when(client.getUserMetadata("user-1")).thenReturn(metadata);
			when(client.updateUserProfile(eq("user-1"), any())).thenReturn(profile);
			when(client.updateUserMetadata(eq("user-1"), any())).thenReturn(metadata);
			when(client.getUserRoles("user-1")).thenReturn(List.of(IdentityRole.realm("role-1", "ADMIN_ROLE")));
			when(client.getUserGroups("user-1"))
				.thenReturn(List.of(new IdentityGroup("group-1", "finance", "/finance")));
			when(client.syncUser(any())).thenReturn(user);

			MvcResult register = mvc
				.perform(post("/api/admin/identity/users")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.header(CorrelationIdContext.HEADER_NAME, "corr-register")
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"profile":{"username":"alice","email":"alice@example.test","firstName":"Alice",
							"lastName":"Smith","emailVerified":true},"enabled":true,
							"metadata":{"attributes":{"department":["engineering"]},
							"requiredActions":["VERIFY_EMAIL"]}}
							"""))
				.andReturn();
			assertEquals(201, register.getResponse().getStatus());
			JsonNode registered = JSON_MAPPER
				.readTree(register.getResponse().getContentAsString(StandardCharsets.UTF_8));
			assertEquals("user-1", registered.get("id").asString());
			assertEquals("alice", registered.get("profile").get("username").asString());
			assertEquals("alice@example.test", registered.get("profile").get("email").asString());
			assertEquals("engineering",
					registered.get("metadata").get("attributes").get("department").get(0).asString());

			ArgumentCaptor<UserRegistrationRequest> registrationCaptor = ArgumentCaptor
				.forClass(UserRegistrationRequest.class);
			verify(client).registerUser(registrationCaptor.capture());
			UserRegistrationRequest registration = registrationCaptor.getValue();
			assertEquals(profile, registration.profile());
			assertEquals(metadata, registration.metadata());
			assertTrue(registration.enabled());

			MvcResult foundById = mvc
				.perform(get("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertOk(foundById, 200);
			MvcResult foundByUsername = mvc
				.perform(get("/api/admin/identity/users/by-username/alice")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertOk(foundByUsername, 200);

			MvcResult search = mvc
				.perform(get("/api/admin/identity/users")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.param("username", "alice")
					.param("enabled", "true")
					.param("exact", "true")
					.param("first", "5")
					.param("max", "10"))
				.andReturn();
			assertOk(search, 200);
			assertEquals(1, JSON_MAPPER
				.readTree(search.getResponse().getContentAsString(StandardCharsets.UTF_8))
				.size());
			ArgumentCaptor<UserSearchQuery> searchCaptor = ArgumentCaptor.forClass(UserSearchQuery.class);
			verify(client).searchUsers(searchCaptor.capture());
			assertEquals("alice", searchCaptor.getValue().username().orElseThrow());
			assertEquals(Optional.of(true), searchCaptor.getValue().enabled());
			assertTrue(searchCaptor.getValue().exact());
			assertEquals(5, searchCaptor.getValue().firstResult());
			assertEquals(10, searchCaptor.getValue().maxResults());

			MvcResult metadataRead = mvc
				.perform(get("/api/admin/identity/users/user-1/metadata")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertOk(metadataRead, 200);

			MvcResult profileUpdate = mvc
				.perform(put("/api/admin/identity/users/user-1/profile")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"username":"alice","email":"alice@example.test","firstName":"Alice",
							"lastName":"Smith","emailVerified":true}
							"""))
				.andReturn();
			assertOk(profileUpdate, 200);

			MvcResult metadataUpdate = mvc
				.perform(put("/api/admin/identity/users/user-1/metadata")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"attributes":{"department":["engineering"]},"requiredActions":["VERIFY_EMAIL"]}
							"""))
				.andReturn();
			assertOk(metadataUpdate, 200);
			verify(client).updateUserMetadata(eq("user-1"), any());

			MvcResult rolesRead = mvc
				.perform(get("/api/admin/identity/users/user-1/roles")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertOk(rolesRead, 200);
			MvcResult groupsRead = mvc
				.perform(get("/api/admin/identity/users/user-1/groups")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertOk(groupsRead, 200);

			MvcResult invite = mvc
				.perform(post("/api/admin/identity/users/user-1/invite")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"actions":["UPDATE_PASSWORD"],"redirectUri":"https://app.example.test/reset",
							"clientId":"customer-api"}
							"""))
				.andReturn();
			assertEquals(204, invite.getResponse().getStatus());
			ArgumentCaptor<UserInviteRequest> inviteCaptor = ArgumentCaptor.forClass(UserInviteRequest.class);
			verify(client).inviteUser(eq("user-1"), inviteCaptor.capture());
			assertEquals(Set.of("UPDATE_PASSWORD"), inviteCaptor.getValue().actions());
			assertEquals("https://app.example.test/reset",
					inviteCaptor.getValue().redirectUri().orElseThrow().toString());
			assertEquals(Optional.of("customer-api"), inviteCaptor.getValue().clientId());

			assertEquals(204, mvc
				.perform(post("/api/admin/identity/users/user-1/activate")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			assertEquals(204, mvc
				.perform(post("/api/admin/identity/users/user-1/deactivate")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			verify(client).activateUser("user-1");
			verify(client).deactivateUser("user-1");

			assertEquals(204, mvc
				.perform(put("/api/admin/identity/users/user-1/roles/realm/ADMIN_ROLE")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			assertEquals(204, mvc
				.perform(delete("/api/admin/identity/users/user-1/roles/realm/ADMIN_ROLE")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			assertEquals(204, mvc
				.perform(put("/api/admin/identity/users/user-1/roles/clients/customer-api/AUDITOR")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			assertEquals(204, mvc
				.perform(delete("/api/admin/identity/users/user-1/roles/clients/customer-api/AUDITOR")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			verify(client).assignRealmRole("user-1", "ADMIN_ROLE");
			verify(client).removeRealmRole("user-1", "ADMIN_ROLE");
			verify(client).assignClientRole("user-1", "customer-api", "AUDITOR");
			verify(client).removeClientRole("user-1", "customer-api", "AUDITOR");

			assertEquals(204, mvc
				.perform(put("/api/admin/identity/users/user-1/groups/group-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			assertEquals(204, mvc
				.perform(delete("/api/admin/identity/users/user-1/groups/group-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			verify(client).assignGroup("user-1", "group-1");
			verify(client).removeGroup("user-1", "group-1");

			MvcResult sync = mvc
				.perform(put("/api/admin/identity/users/sync")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"profile":{"username":"alice","email":"alice@example.test","firstName":"Alice",
							"lastName":"Smith","emailVerified":true},"enabled":true,
							"metadata":{"attributes":{"department":["engineering"]},
							"requiredActions":["VERIFY_EMAIL"]}}
							"""))
				.andReturn();
			assertOk(sync, 200);
			ArgumentCaptor<IdentitySyncRequest> syncCaptor = ArgumentCaptor.forClass(IdentitySyncRequest.class);
			verify(client).syncUser(syncCaptor.capture());
			assertEquals(syncRequest, syncCaptor.getValue());

			assertEquals(204, mvc
				.perform(delete("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn()
				.getResponse()
				.getStatus());
			verify(client).deleteUser("user-1");

			AuditEvent registerEvent = eventFor(audit, "IDENTITY_USER_REGISTER");
			assertEquals(AuditCategory.USER, registerEvent.category());
			assertEquals(AuditOutcome.SUCCESS, registerEvent.outcome());
			assertEquals("admin-subject", registerEvent.actorId().orElseThrow());
			assertEquals("user-1", registerEvent.target().orElseThrow());
			assertEquals("corr-register", registerEvent.correlationId().orElseThrow().value());
			assertEquals("USER_REGISTER", registerEvent.metadata().get("operation"));
			assertTrue(audit.actions().containsAll(List.of("IDENTITY_USER_INVITE", "IDENTITY_USER_SEARCH",
					"IDENTITY_USER_PROFILE_UPDATE", "IDENTITY_USER_METADATA_UPDATE", "IDENTITY_USER_ROLES_READ",
					"IDENTITY_USER_GROUPS_READ", "IDENTITY_USER_ACTIVATE",
					"IDENTITY_USER_DEACTIVATE", "IDENTITY_USER_ROLE_ASSIGN_REALM",
					"IDENTITY_USER_ROLE_REMOVE_REALM", "IDENTITY_USER_ROLE_ASSIGN_CLIENT",
					"IDENTITY_USER_ROLE_REMOVE_CLIENT", "IDENTITY_USER_GROUP_ASSIGN", "IDENTITY_USER_GROUP_REMOVE",
					"IDENTITY_USER_SYNC", "IDENTITY_USER_DELETE")));
		});
	}

	@Test
	void adminCanManageRolesAndGroupsAndAuditEventsArePublished() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			configurePermissionDefinition(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
			RecordingAuditPublisher audit = context.getBean(RecordingAuditPublisher.class);
			MockMvc mvc = mockMvc(context);

			IdentityRole realmRole = IdentityRole.realm("role-1", "ADMIN_ROLE");
			IdentityRole clientRole = IdentityRole.client("role-2", "AUDITOR", "customer-api");
			IdentityGroup group = new IdentityGroup("group-1", "finance", "/finance");
			when(client.createRealmRole(any())).thenReturn(realmRole);
			when(client.findRealmRole("ADMIN_ROLE")).thenReturn(Optional.of(realmRole));
			when(client.createClientRole(eq("customer-api"), any())).thenReturn(clientRole);
			when(client.findClientRole("customer-api", "AUDITOR")).thenReturn(Optional.of(clientRole));
			when(client.createGroup(any())).thenReturn(group);
			when(client.findGroupByPath("/finance")).thenReturn(Optional.of(group));

			MvcResult createRealmRole = mvc
				.perform(post("/api/admin/identity/roles/realm")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("{\"name\":\"ADMIN_ROLE\",\"description\":\"Administers identity\"}"))
				.andReturn();
			assertEquals(201, createRealmRole.getResponse().getStatus());
			JsonNode realmRoleJson = JSON_MAPPER
				.readTree(createRealmRole.getResponse().getContentAsString(StandardCharsets.UTF_8));
			assertEquals("role-1", realmRoleJson.get("id").asString());
			assertEquals("ADMIN_ROLE", realmRoleJson.get("name").asString());
			assertTrue(realmRoleJson.get("clientId").isNull());

			assertOk(mvc
				.perform(get("/api/admin/identity/roles/realm/ADMIN_ROLE")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn(), 200);

			MvcResult createClientRole = mvc
				.perform(post("/api/admin/identity/roles/clients/customer-api")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("{\"name\":\"AUDITOR\"}"))
				.andReturn();
			assertEquals(201, createClientRole.getResponse().getStatus());
			assertEquals("customer-api", JSON_MAPPER
				.readTree(createClientRole.getResponse().getContentAsString(StandardCharsets.UTF_8))
				.get("clientId")
				.asString());

			assertOk(mvc
				.perform(get("/api/admin/identity/roles/clients/customer-api/AUDITOR")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn(), 200);

			MvcResult createGroup = mvc
				.perform(post("/api/admin/identity/groups")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("{\"name\":\"finance\"}"))
				.andReturn();
			assertEquals(201, createGroup.getResponse().getStatus());
			JsonNode createdGroup = JSON_MAPPER
				.readTree(createGroup.getResponse().getContentAsString(StandardCharsets.UTF_8));
			assertEquals("group-1", createdGroup.get("id").asString());
			assertEquals("/finance", createdGroup.get("path").asString());

			assertOk(mvc
				.perform(get("/api/admin/identity/groups")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.param("path", "/finance"))
				.andReturn(), 200);

			for (String path : List.of("/api/admin/identity/roles/realm/ADMIN_ROLE",
					"/api/admin/identity/roles/clients/customer-api/AUDITOR",
					"/api/admin/identity/groups/group-1")) {
				assertEquals(204, mvc.perform(delete(path).header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
					.andReturn()
					.getResponse()
					.getStatus());
			}

			verify(client).deleteRealmRole("ADMIN_ROLE");
			verify(client).deleteClientRole("customer-api", "AUDITOR");
			verify(client).deleteGroup("group-1");
			assertTrue(audit.actions().containsAll(List.of("IDENTITY_ROLE_CREATE_REALM",
					"IDENTITY_ROLE_FIND_REALM", "IDENTITY_ROLE_DELETE_REALM", "IDENTITY_ROLE_CREATE_CLIENT",
					"IDENTITY_ROLE_FIND_CLIENT", "IDENTITY_ROLE_DELETE_CLIENT", "IDENTITY_GROUP_CREATE",
					"IDENTITY_GROUP_FIND", "IDENTITY_GROUP_DELETE")));
			assertEquals(AuditCategory.ROLE, eventFor(audit, "IDENTITY_ROLE_CREATE_REALM").category());
			assertEquals(AuditCategory.GROUP, eventFor(audit, "IDENTITY_GROUP_FIND").category());
			assertEquals("group-1", eventFor(audit, "IDENTITY_GROUP_FIND").target().orElseThrow());
		});
	}

	@Test
	void anonymousAndNonAdminRequestsAreDeniedAndNonAdminDenialsAreAudited() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			configurePermissionDefinition(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
			RecordingAuditPublisher audit = context.getBean(RecordingAuditPublisher.class);
			MockMvc mvc = mockMvc(context);

			assertError(mvc.perform(get("/api/admin/identity/users/user-1")).andReturn(), 401,
					SecurityErrorCode.AUTHENTICATION_REQUIRED);
			assertError(mvc
				.perform(get("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer("bad-token")))
				.andReturn(), 401, SecurityErrorCode.AUTHENTICATION_FAILED);
			assertTrue(audit.events().isEmpty());

			assertError(mvc
				.perform(get("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(VIEWER_TOKEN)))
				.andReturn(), 403, SecurityErrorCode.FORBIDDEN);
			verifyNoInteractions(client);
			AuditEvent denied = eventFor(audit, "IDENTITY_USER_FIND_BY_ID");
			assertEquals(AuditOutcome.DENIED, denied.outcome());
			assertEquals("viewer-subject", denied.actorId().orElseThrow());
			assertTrue(denied.target().isEmpty());

			when(client.findUserById("user-1"))
				.thenReturn(Optional.of(new IdentityUser("user-1", UserProfile.of("alice"), true,
								UserMetadata.empty())));
			assertOk(mvc
				.perform(get("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn(), 200);
		});
	}

	@Test
	void validationFailuresReturnSafeErrorsWithoutCallingProvider() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			configurePermissionDefinition(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
			MockMvc mvc = mockMvc(context);

			MvcResult invalidBody = mvc
				.perform(post("/api/admin/identity/users")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"profile":{"username":"","email":"sensitive@example.test"},
							"enabled":true}
							"""))
				.andReturn();
			assertError(invalidBody, 400, SecurityErrorCode.VALIDATION_FAILED);
			assertFalse(invalidBody.getResponse()
				.getContentAsString(StandardCharsets.UTF_8)
				.contains("sensitive"));

			MvcResult malformed = mvc
				.perform(post("/api/admin/identity/users")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("{"))
				.andReturn();
			assertError(malformed, 400, SecurityErrorCode.INVALID_REQUEST);

			assertError(mvc
				.perform(get("/api/admin/identity/users")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.param("max", "0"))
				.andReturn(), 400, SecurityErrorCode.VALIDATION_FAILED);

			assertError(mvc
				.perform(post("/api/admin/identity/users/user-1/invite")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"actions":["UPDATE_PASSWORD"],
							"redirectUri":"https://app.example.test/reset"}
							"""))
				.andReturn(), 400, SecurityErrorCode.VALIDATION_FAILED);

			assertError(mvc
				.perform(get("/api/admin/identity/groups")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN))
					.param("path", "relative-path"))
				.andReturn(), 400, SecurityErrorCode.VALIDATION_FAILED);

			verifyNoInteractions(client);
		});
	}

	@Test
	void providerFailuresReturnSafeErrorsAndAuditFailureOutcomes() throws Exception {
		this.contextRunner.run(context -> {
			assertNull(context.getStartupFailure());
			configurePermissionDefinition(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
			RecordingAuditPublisher audit = context.getBean(RecordingAuditPublisher.class);
			MockMvc mvc = mockMvc(context);

			when(client.findUserById("missing")).thenReturn(Optional.empty());
			when(client.getUserProfile("broken"))
				.thenThrow(new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE,
						new IllegalStateException("provider-secret-body")));
			when(client.getAccountStatus("boom")).thenThrow(new RuntimeException("internal-secret-detail"));

			MvcResult missing = mvc
				.perform(get("/api/admin/identity/users/missing")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertError(missing, 404, SecurityErrorCode.NOT_FOUND);

			MvcResult unavailable = mvc
				.perform(get("/api/admin/identity/users/broken/profile")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertError(unavailable, 503, SecurityErrorCode.INTEGRATION_UNAVAILABLE);
			String unavailableBody = unavailable.getResponse().getContentAsString(StandardCharsets.UTF_8);
			assertFalse(unavailableBody.contains("provider-secret-body"));

			MvcResult internal = mvc
				.perform(get("/api/admin/identity/users/boom/status")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn();
			assertError(internal, 500, SecurityErrorCode.INTERNAL_ERROR);
			String internalBody = internal.getResponse().getContentAsString(StandardCharsets.UTF_8);
			assertFalse(internalBody.contains("internal-secret-detail"));

			assertTrue(audit.events().stream()
				.anyMatch(event -> "IDENTITY_USER_FIND_BY_ID".equals(event.action())
						&& event.outcome() == AuditOutcome.FAILURE));
			assertTrue(audit.events().stream()
				.anyMatch(event -> "IDENTITY_USER_PROFILE_READ".equals(event.action())
						&& event.outcome() == AuditOutcome.ERROR));
			assertTrue(audit.events().stream()
				.anyMatch(event -> "IDENTITY_USER_STATUS_READ".equals(event.action())
						&& event.outcome() == AuditOutcome.ERROR));
		});
	}

	@Test
	void missingPermissionResolverFailsClosed() throws Exception {
		baseRunner(TestJwtDecoderConfiguration.class, TestIdentityCoreConfiguration.class,
				TestRecordingAuditConfiguration.class).run(context -> {
			assertNull(context.getStartupFailure());
			MockMvc mvc = mockMvc(context);
			IdentityManagementClient client = context.getBean(IdentityManagementClient.class);

			assertError(mvc
				.perform(get("/api/admin/identity/users/user-1")
					.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
				.andReturn(), 403, SecurityErrorCode.FORBIDDEN);
			verifyNoInteractions(client);
			assertEquals(AuditOutcome.DENIED,
					eventFor(context.getBean(RecordingAuditPublisher.class), "IDENTITY_USER_FIND_BY_ID").outcome());
		});
	}

	@Test
	void auditDeliveryFailureFailsClosedWithSafeError() throws Exception {
		baseRunner(TestJwtDecoderConfiguration.class, TestIdentityCoreConfiguration.class,
				TestIdentityPermissionResolverConfiguration.class, TestFailingAuditConfiguration.class).run(context -> {
					assertNull(context.getStartupFailure());
					configurePermissionDefinition(context);
					IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
					MockMvc mvc = mockMvc(context);

					MvcResult result = mvc
						.perform(delete("/api/admin/identity/users/user-1")
							.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
						.andReturn();
					assertError(result, 503, SecurityErrorCode.AUDIT_FAILURE);
					assertFalse(result.getResponse()
						.getContentAsString(StandardCharsets.UTF_8)
						.contains("audit-secret"));
					verify(client).deleteUser("user-1");
				});
	}

	@Test
	void disabledIdentityManagementRegistersNoControllersAndEndpointsAreAbsent() throws Exception {
		baseRunner(TestJwtDecoderConfiguration.class)
			.withPropertyValues("enterprise.security.identity-management.enabled=false")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.getBeansOfType(IdentityUserAdminController.class).isEmpty());
				assertTrue(context.getBeansOfType(IdentityRoleAdminController.class).isEmpty());
				assertTrue(context.getBeansOfType(IdentityGroupAdminController.class).isEmpty());
				assertTrue(context.getBeansOfType(IdentityAdministrationExecutor.class).isEmpty());
				assertTrue(context.getBeansOfType(IdentityManagementClient.class).isEmpty());
				assertTrue(context.getBeansOfType(AuditPublisher.class).isEmpty());

				MockMvc mvc = mockMvc(context);
				MvcResult result = mvc
					.perform(get("/api/admin/identity/users")
						.header(HttpHeaders.AUTHORIZATION, bearer(ADMIN_TOKEN)))
					.andReturn();
				assertError(result, 404, SecurityErrorCode.NOT_FOUND);
			});
	}

	private static WebApplicationContextRunner baseRunner(Class<?>... userConfigurations) {
		return new WebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(
					SudarshanAutoConfiguration.class,
					SudarshanErrorHandlingAutoConfiguration.class,
					SudarshanJwtAutoConfiguration.class,
					SudarshanSecurityFilterChainAutoConfiguration.class,
					SudarshanOpenApiAutoConfiguration.class,
					SudarshanOptionalFeatureAutoConfiguration.class,
					SecurityAutoConfiguration.class,
					ServletWebSecurityAutoConfiguration.class,
					SecurityFilterAutoConfiguration.class,
					WebMvcAutoConfiguration.class,
					HttpMessageConvertersAutoConfiguration.class,
					JacksonAutoConfiguration.class,
					ValidationAutoConfiguration.class))
			.withUserConfiguration(userConfigurations)
			.withPropertyValues("enterprise.security.keycloak.server-url=https://keycloak.example.test",
					"enterprise.security.keycloak.realm=demo",
					"enterprise.security.keycloak.client-id=customer-api",
					"enterprise.security.keycloak.issuer-uri=" + DEFAULT_ISSUER,
					"enterprise.security.identity-management.enabled=true",
					"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
					"enterprise.security.keycloak.admin.client-id=identity-admin",
					"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret",
					"enterprise.security.authorization.enabled=true",
					"enterprise.security.authorization.permissions.enabled=true");
	}

	private static void configurePermissionDefinition(WebApplicationContext context) {
		context.getBean(PermissionRegistry.class)
			.define(PermissionDefinition.of(Permission.of(ADMIN_PERMISSION), Resource.of("identity-administration"),
					Action.of("MANAGE")));
	}

	private static MockMvc mockMvc(WebApplicationContext context) {
		CorrelationIdFilter correlationIdFilter = context.getBean(CorrelationIdFilter.class);
		Filter springSecurityFilterChain = context.getBean("springSecurityFilterChain", Filter.class);
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(correlationIdFilter, springSecurityFilterChain)
			.build();
	}

	private static String bearer(String token) {
		return "Bearer " + token;
	}

	private static void assertOk(MvcResult result, int expectedStatus) throws Exception {
		assertEquals(expectedStatus, result.getResponse().getStatus());
		JsonNode body = JSON_MAPPER.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
		assertNotNull(body);
	}

	private static void assertError(MvcResult result, int expectedStatus, SecurityErrorCode expectedCode)
			throws Exception {
		MockHttpServletResponse response = result.getResponse();
		assertEquals(expectedStatus, response.getStatus());
		String body = response.getContentAsString(StandardCharsets.UTF_8);
		JsonNode json = JSON_MAPPER.readTree(body);
		assertEquals(expectedCode.code(), json.get("error").asString());
		assertEquals(expectedCode.defaultMessage(), json.get("message").asString());
		assertFalse(body.contains("test-only-admin-secret"));
		assertFalse(body.contains("jwt-decode-secret"));
	}

	private static AuditEvent eventFor(RecordingAuditPublisher audit, String action) {
		return audit.events()
			.stream()
			.filter(event -> action.equals(event.action()))
			.findFirst()
			.orElseThrow(() -> new AssertionError("missing audit event " + action + ": " + audit.actions()));
	}

	@Configuration(proxyBeanMethods = false)
	static class TestJwtDecoderConfiguration {

		@Bean
		JwtDecoder jwtDecoder() {
			return token -> switch (token) {
				case ADMIN_TOKEN -> jwt(token, "admin-subject")
					.claim("realm_access", Map.of("roles", List.of("IDENTITY_ADMIN")))
					.build();
				case VIEWER_TOKEN -> jwt(token, "viewer-subject")
					.claim("realm_access", Map.of("roles", List.of("VIEWER")))
					.build();
				default -> throw new BadJwtException("jwt-decode-secret:" + token);
			};
		}

		private static Jwt.Builder jwt(String tokenValue, String subject) {
			return Jwt.withTokenValue(tokenValue)
				.header("alg", "RS256")
				.header("typ", "JWT")
				.issuer(DEFAULT_ISSUER)
				.subject(subject)
				.audience(List.of("customer-api"))
				.issuedAt(Instant.now().minusSeconds(5))
				.expiresAt(Instant.now().plusSeconds(300))
				.claim("typ", "Bearer")
				.claim("azp", "customer-api");
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestIdentityCoreConfiguration {

		@Bean
		IdentityManagementClient identityManagementClient() {
			return mock(IdentityManagementClient.class);
		}

		@Bean
		PermissionGrantSource identityAdminPermissionGrantSource() {
			return request -> "admin-subject".equals(request.principal().subject())
					? List.of(Permission.of(ADMIN_PERMISSION)) : List.of();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestRecordingAuditConfiguration {

		@Bean
		RecordingAuditPublisher recordingAuditPublisher() {
			return new RecordingAuditPublisher();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestIdentityPermissionResolverConfiguration {

		@Bean
		IdentityAdministrationPermissionResolver identityAdministrationPermissionResolver() {
			return operation -> IdentityAdministrationPermissionRequirement.of(
					Resource.of("identity-administration"), Action.of("MANAGE"), Permission.of(ADMIN_PERMISSION));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class TestFailingAuditConfiguration {

		@Bean
		AuditPublisher failingAuditPublisher() {
			return event -> {
				throw new IllegalStateException("audit-secret");
			};
		}

	}

	static final class RecordingAuditPublisher implements AuditPublisher {

		private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

		@Override
		public void publish(AuditEvent event) {
			this.events.add(event);
		}

		List<AuditEvent> events() {
			return List.copyOf(this.events);
		}

		List<String> actions() {
			return this.events.stream().map(AuditEvent::action).toList();
		}

	}

}
