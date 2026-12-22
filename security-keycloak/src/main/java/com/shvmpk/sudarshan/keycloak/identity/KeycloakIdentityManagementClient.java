package com.shvmpk.sudarshan.keycloak.identity;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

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
import com.shvmpk.sudarshan.keycloak.identity.KeycloakAdminTransport.TransportResponse;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Keycloak Admin REST implementation of {@link IdentityManagementClient}.
 *
 * <p>Uses only supported Keycloak Admin REST endpoints over Spring
 * {@link RestClient}; no Keycloak admin client library is required at
 * runtime. Registration, invitation, profile, activation, metadata, status,
 * role, group, synchronization, and administrative operations validate inputs
 * locally, preserve untouched fields on partial updates, and translate
 * provider failures into safe {@link SudarshanException} codes. Admin
 * credentials, access tokens, user attributes, and provider error bodies are
 * never logged or included in exception messages.</p>
 */
public class KeycloakIdentityManagementClient implements IdentityManagementClient {

	private static final String BRIEF_REPRESENTATION = "briefRepresentation";

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final KeycloakAdminTransport transport;

	public KeycloakIdentityManagementClient(String adminBaseUrl, String serverUrl, String realm, String clientId,
			String clientSecret) {
		this(adminBaseUrl, serverUrl, realm, clientId, clientSecret,
				com.shvmpk.sudarshan.authentication.oauth2.RestClientOAuth2TokenClient.defaultRestClient());
	}

	public KeycloakIdentityManagementClient(String adminBaseUrl, String serverUrl, String realm, String clientId,
			String clientSecret, RestClient restClient) {
		this.transport = new KeycloakAdminTransport(adminBaseUrl, serverUrl, realm, clientId, clientSecret,
				restClient);
	}

	@Override
	public IdentityUser registerUser(UserRegistrationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		ObjectNode body = userRepresentation(request.profile(), request.enabled(), request.metadata());
		TransportResponse response = this.transport.execute(HttpMethod.POST, List.of("users"), null,
				serialize(body), false);
		String userId = extractLocationId(response);
		return fetchIdentityUser(userId);
	}

	@Override
	public void inviteUser(String userId, UserInviteRequest request) {
		String validatedUserId = requireText(userId, "userId", 255);
		Objects.requireNonNull(request, "request must not be null");
		Map<String, String> query = new LinkedHashMap<>();
		request.clientId().ifPresent(clientId -> query.put("client_id", clientId));
		request.redirectUri().ifPresent(uri -> query.put("redirect_uri", uri.toString()));
		ArrayNode actions = JSON.createArrayNode();
		request.actions().stream().sorted().forEach(actions::add);
		this.transport.execute(HttpMethod.PUT, List.of("users", validatedUserId, "execute-actions-email"), query,
				serialize(actions), false);
	}

	@Override
	public Optional<IdentityUser> findUserById(String userId) {
		String validatedUserId = requireText(userId, "userId", 255);
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("users", validatedUserId), null, null, true);
		if (response == null) {
			return Optional.empty();
		}
		return Optional.of(parseIdentityUser(parseObject(requireBody(response))));
	}

	@Override
	public Optional<IdentityUser> findUserByUsername(String username) {
		String validatedUsername = requireText(username, "username", 255);
		Map<String, String> query = new LinkedHashMap<>();
		query.put("username", validatedUsername);
		query.put("exact", "true");
		query.put(BRIEF_REPRESENTATION, "false");
		query.put("max", "2");
		TransportResponse response = this.transport.execute(HttpMethod.GET, List.of("users"), query, null, false);
		ArrayNode users = parseArray(requireBody(response));
		for (JsonNode user : users) {
			ObjectNode userObject = requireObjectNode(user);
			String candidateUsername = requiredString(userObject, "username");
			if (validatedUsername.equalsIgnoreCase(candidateUsername)) {
				String userId = requiredString(userObject, "id");
				return Optional.of(fetchIdentityUser(userId));
			}
		}
		return Optional.empty();
	}

	@Override
	public List<IdentityUser> searchUsers(UserSearchQuery query) {
		Objects.requireNonNull(query, "query must not be null");
		Map<String, String> parameters = new LinkedHashMap<>();
		query.username().ifPresent(value -> parameters.put("username", value));
		query.email().ifPresent(value -> parameters.put("email", value));
		query.search().ifPresent(value -> parameters.put("search", value));
		query.enabled().ifPresent(value -> parameters.put("enabled", Boolean.toString(value)));
		parameters.put("exact", Boolean.toString(query.exact()));
		parameters.put("first", Integer.toString(query.firstResult()));
		parameters.put("max", Integer.toString(query.maxResults()));
		parameters.put(BRIEF_REPRESENTATION, "false");
		TransportResponse response = this.transport.execute(HttpMethod.GET, List.of("users"), parameters, null,
				false);
		ArrayNode users = parseArray(requireBody(response));
		List<IdentityUser> results = new ArrayList<>(users.size());
		for (JsonNode user : users) {
			results.add(parseIdentityUser(user));
		}
		return List.copyOf(results);
	}

	@Override
	public UserProfile getUserProfile(String userId) {
		return parseProfile(fetchUserObject(requireText(userId, "userId", 255)));
	}

	@Override
	public UserProfile updateUserProfile(String userId, UserProfile profile) {
		String validatedUserId = requireText(userId, "userId", 255);
		Objects.requireNonNull(profile, "profile must not be null");
		ObjectNode user = fetchUserObject(validatedUserId).deepCopy();
		applyProfile(user, profile);
		updateUser(validatedUserId, user);
		return parseProfile(fetchUserObject(validatedUserId));
	}

	@Override
	public void activateUser(String userId) {
		setUserEnabled(requireText(userId, "userId", 255), true);
	}

	@Override
	public void deactivateUser(String userId) {
		setUserEnabled(requireText(userId, "userId", 255), false);
	}

	@Override
	public AccountStatus getAccountStatus(String userId) {
		ObjectNode user = fetchUserObject(requireText(userId, "userId", 255));
		try {
			return new AccountStatus(requiredString(user, "id"), requiredString(user, "username"),
					booleanOrDefault(user, "enabled", false), booleanOrDefault(user, "emailVerified", false),
					parseRequiredActions(user.get("requiredActions")));
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	@Override
	public UserMetadata getUserMetadata(String userId) {
		return parseMetadata(fetchUserObject(requireText(userId, "userId", 255)));
	}

	@Override
	public UserMetadata updateUserMetadata(String userId, UserMetadata metadata) {
		String validatedUserId = requireText(userId, "userId", 255);
		Objects.requireNonNull(metadata, "metadata must not be null");
		ObjectNode user = fetchUserObject(validatedUserId).deepCopy();
		user.set("attributes", attributesNode(metadata.attributes()));
		user.set("requiredActions", stringArray(metadata.requiredActions()));
		updateUser(validatedUserId, user);
		return parseMetadata(fetchUserObject(validatedUserId));
	}

	@Override
	public List<IdentityRole> getUserRoles(String userId) {
		String validatedUserId = requireText(userId, "userId", 255);
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("users", validatedUserId, "role-mappings"), null, null, false);
		ObjectNode mappings = parseObject(requireBody(response));
		List<IdentityRole> roles = new ArrayList<>();
		JsonNode realmMappings = mappings.get("realmMappings");
		if (realmMappings != null && !realmMappings.isNull()) {
			if (!realmMappings.isArray()) {
				throw malformed();
			}
			for (JsonNode role : realmMappings) {
				roles.add(parseRole(role, Optional.empty()));
			}
		}
		JsonNode clientMappings = mappings.get("clientMappings");
		if (clientMappings != null && !clientMappings.isNull()) {
			if (!clientMappings.isObject()) {
				throw malformed();
			}
			for (Map.Entry<String, JsonNode> entry : clientMappings.properties()) {
				if (entry.getKey().isBlank()) {
					throw malformed();
				}
				ObjectNode clientMapping = requireObjectNode(entry.getValue());
				JsonNode clientRoles = clientMapping.get("mappings");
				if (clientRoles == null || clientRoles.isNull()) {
					continue;
				}
				if (!clientRoles.isArray()) {
					throw malformed();
				}
				for (JsonNode role : clientRoles) {
					roles.add(parseRole(role, Optional.of(entry.getKey())));
				}
			}
		}
		return List.copyOf(roles);
	}

	@Override
	public IdentityRole createRealmRole(RoleDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		this.transport.execute(HttpMethod.POST, List.of("roles"), null,
				serialize(roleRepresentation(definition)), false);
		return findRealmRole(definition.name())
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE));
	}

	@Override
	public void deleteRealmRole(String roleName) {
		this.transport.execute(HttpMethod.DELETE, List.of("roles", requireText(roleName, "roleName", 255)), null,
				null, false);
	}

	@Override
	public Optional<IdentityRole> findRealmRole(String roleName) {
		String validatedRoleName = requireText(roleName, "roleName", 255);
		TransportResponse response = this.transport.execute(HttpMethod.GET, List.of("roles", validatedRoleName),
				null, null, true);
		if (response == null) {
			return Optional.empty();
		}
		return Optional.of(parseRole(parseJson(requireBody(response)), Optional.empty()));
	}

	@Override
	public IdentityRole createClientRole(String clientId, RoleDefinition definition) {
		String validatedClientId = requireText(clientId, "clientId", 255);
		Objects.requireNonNull(definition, "definition must not be null");
		String clientUuid = requireClientUuid(validatedClientId);
		this.transport.execute(HttpMethod.POST, List.of("clients", clientUuid, "roles"), null,
				serialize(roleRepresentation(definition)), false);
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("clients", clientUuid, "roles", definition.name()), null, null, true);
		if (response == null) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
		return parseRole(parseJson(requireBody(response)), Optional.of(validatedClientId));
	}

	@Override
	public void deleteClientRole(String clientId, String roleName) {
		String validatedClientId = requireText(clientId, "clientId", 255);
		String validatedRoleName = requireText(roleName, "roleName", 255);
		String clientUuid = requireClientUuid(validatedClientId);
		this.transport.execute(HttpMethod.DELETE, List.of("clients", clientUuid, "roles", validatedRoleName), null,
				null, false);
	}

	@Override
	public Optional<IdentityRole> findClientRole(String clientId, String roleName) {
		String validatedClientId = requireText(clientId, "clientId", 255);
		String validatedRoleName = requireText(roleName, "roleName", 255);
		Optional<String> clientUuid = findClientUuid(validatedClientId);
		if (clientUuid.isEmpty()) {
			return Optional.empty();
		}
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("clients", clientUuid.get(), "roles", validatedRoleName), null, null, true);
		if (response == null) {
			return Optional.empty();
		}
		return Optional.of(parseRole(parseJson(requireBody(response)), Optional.of(validatedClientId)));
	}

	@Override
	public void assignRealmRole(String userId, String roleName) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedRoleName = requireText(roleName, "roleName", 255);
		IdentityRole role = findRealmRole(validatedRoleName)
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND));
		this.transport.execute(HttpMethod.POST, List.of("users", validatedUserId, "role-mappings", "realm"), null,
				serialize(roleReferenceArray(role)), false);
	}

	@Override
	public void removeRealmRole(String userId, String roleName) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedRoleName = requireText(roleName, "roleName", 255);
		IdentityRole role = findRealmRole(validatedRoleName)
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND));
		this.transport.execute(HttpMethod.DELETE, List.of("users", validatedUserId, "role-mappings", "realm"), null,
				serialize(roleReferenceArray(role)), false);
	}

	@Override
	public void assignClientRole(String userId, String clientId, String roleName) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedClientId = requireText(clientId, "clientId", 255);
		String clientUuid = requireClientUuid(validatedClientId);
		IdentityRole role = requireClientRole(clientUuid, validatedClientId, requireText(roleName, "roleName", 255));
		this.transport.execute(HttpMethod.POST,
				List.of("users", validatedUserId, "role-mappings", "clients", clientUuid), null,
				serialize(roleReferenceArray(role)), false);
	}

	@Override
	public void removeClientRole(String userId, String clientId, String roleName) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedClientId = requireText(clientId, "clientId", 255);
		String clientUuid = requireClientUuid(validatedClientId);
		IdentityRole role = requireClientRole(clientUuid, validatedClientId, requireText(roleName, "roleName", 255));
		this.transport.execute(HttpMethod.DELETE,
				List.of("users", validatedUserId, "role-mappings", "clients", clientUuid), null,
				serialize(roleReferenceArray(role)), false);
	}

	@Override
	public List<IdentityGroup> getUserGroups(String userId) {
		String validatedUserId = requireText(userId, "userId", 255);
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("users", validatedUserId, "groups"), Map.of(BRIEF_REPRESENTATION, "false"), null, false);
		ArrayNode groups = parseArray(requireBody(response));
		List<IdentityGroup> results = new ArrayList<>(groups.size());
		for (JsonNode group : groups) {
			results.add(parseGroup(group));
		}
		return List.copyOf(results);
	}

	@Override
	public IdentityGroup createGroup(GroupDefinition definition) {
		Objects.requireNonNull(definition, "definition must not be null");
		ObjectNode body = JSON.createObjectNode();
		body.put("name", definition.name());
		List<String> path = new ArrayList<>();
		path.add("groups");
		definition.parentGroupId().ifPresent(parent -> path.add(parent));
		if (definition.parentGroupId().isPresent()) {
			path.add("children");
		}
		TransportResponse response = this.transport.execute(HttpMethod.POST, path, null, serialize(body), false);
		String groupId = extractLocationId(response);
		TransportResponse fetchResponse = this.transport.execute(HttpMethod.GET, List.of("groups", groupId), null,
				null, false);
		return parseGroup(parseJson(requireBody(fetchResponse)));
	}

	@Override
	public void deleteGroup(String groupId) {
		this.transport.execute(HttpMethod.DELETE, List.of("groups", requireText(groupId, "groupId", 255)), null, null,
				false);
	}

	@Override
	public Optional<IdentityGroup> findGroupByPath(String path) {
		String validatedPath = requireGroupPath(path);
		List<String> segments = new ArrayList<>();
		segments.add("group-by-path");
		for (String segment : validatedPath.substring(1).split("/")) {
			segments.add(segment);
		}
		TransportResponse response = this.transport.execute(HttpMethod.GET, segments, null, null, true);
		if (response == null) {
			return Optional.empty();
		}
		return Optional.of(parseGroup(parseJson(requireBody(response))));
	}

	@Override
	public void assignGroup(String userId, String groupId) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedGroupId = requireText(groupId, "groupId", 255);
		this.transport.execute(HttpMethod.PUT, List.of("users", validatedUserId, "groups", validatedGroupId), null,
				null, false);
	}

	@Override
	public void removeGroup(String userId, String groupId) {
		String validatedUserId = requireText(userId, "userId", 255);
		String validatedGroupId = requireText(groupId, "groupId", 255);
		this.transport.execute(HttpMethod.DELETE, List.of("users", validatedUserId, "groups", validatedGroupId), null,
				null, false);
	}

	@Override
	public IdentityUser syncUser(IdentitySyncRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Optional<IdentityUser> existing = findUserByUsername(request.profile().username());
		if (existing.isPresent()) {
			String userId = existing.get().id();
			ObjectNode user = fetchUserObject(userId).deepCopy();
			applyProfile(user, request.profile());
			user.put("enabled", request.enabled());
			user.set("attributes", attributesNode(request.metadata().attributes()));
			user.set("requiredActions", stringArray(request.metadata().requiredActions()));
			updateUser(userId, user);
			return fetchIdentityUser(userId);
		}
		return registerUser(new UserRegistrationRequest(request.profile(), request.enabled(), request.metadata()));
	}

	@Override
	public void deleteUser(String userId) {
		this.transport.execute(HttpMethod.DELETE, List.of("users", requireText(userId, "userId", 255)), null, null,
				false);
	}

	private IdentityUser fetchIdentityUser(String userId) {
		return parseIdentityUser(fetchUserObject(userId));
	}

	private ObjectNode fetchUserObject(String userId) {
		TransportResponse response = this.transport.execute(HttpMethod.GET, List.of("users", userId), null, null,
				false);
		return parseObject(requireBody(response));
	}

	private void updateUser(String userId, ObjectNode representation) {
		this.transport.execute(HttpMethod.PUT, List.of("users", userId), null, serialize(representation), false);
	}

	private void setUserEnabled(String userId, boolean enabled) {
		ObjectNode user = fetchUserObject(userId).deepCopy();
		user.put("enabled", enabled);
		updateUser(userId, user);
	}

	private Optional<String> findClientUuid(String clientId) {
		TransportResponse response = this.transport.execute(HttpMethod.GET, List.of("clients"),
				Map.of("clientId", clientId), null, false);
		ArrayNode clients = parseArray(requireBody(response));
		for (JsonNode client : clients) {
			ObjectNode clientObject = requireObjectNode(client);
			String candidateClientId = requiredString(clientObject, "clientId");
			if (clientId.equals(candidateClientId)) {
				return Optional.of(requiredString(clientObject, "id"));
			}
		}
		return Optional.empty();
	}

	private String requireClientUuid(String clientId) {
		return findClientUuid(clientId)
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND));
	}

	private IdentityRole requireClientRole(String clientUuid, String clientId, String roleName) {
		TransportResponse response = this.transport.execute(HttpMethod.GET,
				List.of("clients", clientUuid, "roles", roleName), null, null, true);
		if (response == null) {
			throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		return parseRole(parseJson(requireBody(response)), Optional.of(clientId));
	}

	private static ObjectNode userRepresentation(UserProfile profile, boolean enabled, UserMetadata metadata) {
		ObjectNode user = JSON.createObjectNode();
		user.put("username", profile.username());
		putOptional(user, "email", profile.email());
		putOptional(user, "firstName", profile.firstName());
		putOptional(user, "lastName", profile.lastName());
		user.put("enabled", enabled);
		user.put("emailVerified", profile.emailVerified());
		user.set("attributes", attributesNode(metadata.attributes()));
		user.set("requiredActions", stringArray(metadata.requiredActions()));
		return user;
	}

	private static void applyProfile(ObjectNode user, UserProfile profile) {
		user.put("username", profile.username());
		applyOptional(user, "email", profile.email());
		applyOptional(user, "firstName", profile.firstName());
		applyOptional(user, "lastName", profile.lastName());
		user.put("emailVerified", profile.emailVerified());
	}

	private static void putOptional(ObjectNode target, String field, Optional<String> value) {
		value.ifPresent(present -> target.put(field, present));
	}

	private static void applyOptional(ObjectNode target, String field, Optional<String> value) {
		if (value.isPresent()) {
			target.put(field, value.get());
		}
		else {
			target.remove(field);
		}
	}

	private static ObjectNode roleRepresentation(RoleDefinition definition) {
		ObjectNode role = JSON.createObjectNode();
		role.put("name", definition.name());
		definition.description().ifPresent(description -> role.put("description", description));
		return role;
	}

	private static ArrayNode roleReferenceArray(IdentityRole role) {
		ObjectNode reference = JSON.createObjectNode();
		reference.put("id", role.id());
		reference.put("name", role.name());
		ArrayNode roles = JSON.createArrayNode();
		roles.add(reference);
		return roles;
	}

	private static ObjectNode attributesNode(Map<String, List<String>> attributes) {
		ObjectNode node = JSON.createObjectNode();
		for (Map.Entry<String, List<String>> entry : attributes.entrySet()) {
			node.set(entry.getKey(), stringArray(entry.getValue()));
		}
		return node;
	}

	private static ArrayNode stringArray(Collection<String> values) {
		ArrayNode array = JSON.createArrayNode();
		for (String value : values) {
			array.add(value);
		}
		return array;
	}

	private static UserProfile parseProfile(ObjectNode user) {
		try {
			return new UserProfile(requiredString(user, "username"), optionalProfileField(user, "email"),
					optionalProfileField(user, "firstName"), optionalProfileField(user, "lastName"),
					booleanOrDefault(user, "emailVerified", false));
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static IdentityUser parseIdentityUser(JsonNode node) {
		ObjectNode user = requireObjectNode(node);
		try {
			UserProfile profile = parseProfile(user);
			UserMetadata metadata = parseMetadata(user);
			return new IdentityUser(requiredString(user, "id"), profile,
					booleanOrDefault(user, "enabled", false), metadata);
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static UserMetadata parseMetadata(ObjectNode user) {
		try {
			return new UserMetadata(parseAttributes(user.get("attributes")),
					parseRequiredActions(user.get("requiredActions")));
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static Map<String, List<String>> parseAttributes(JsonNode node) {
		if (node == null || node.isNull()) {
			return Map.of();
		}
		if (!node.isObject()) {
			throw malformed();
		}
		Map<String, List<String>> attributes = new LinkedHashMap<>();
		for (Map.Entry<String, JsonNode> entry : node.properties()) {
			JsonNode valuesNode = entry.getValue();
			if (valuesNode == null || !valuesNode.isArray()) {
				throw malformed();
			}
			List<String> values = new ArrayList<>(valuesNode.size());
			for (JsonNode value : valuesNode) {
				if (value == null || !value.isString()) {
					throw malformed();
				}
				values.add(value.stringValue());
			}
			attributes.put(entry.getKey(), values);
		}
		return attributes;
	}

	private static Set<String> parseRequiredActions(JsonNode node) {
		if (node == null || node.isNull()) {
			return Set.of();
		}
		if (!node.isArray()) {
			throw malformed();
		}
		Set<String> actions = new LinkedHashSet<>();
		for (JsonNode action : node) {
			if (action == null || !action.isString() || action.stringValue().isBlank()) {
				throw malformed();
			}
			actions.add(action.stringValue());
		}
		return actions;
	}

	private static IdentityRole parseRole(JsonNode node, Optional<String> clientId) {
		ObjectNode role = requireObjectNode(node);
		try {
			String id = requiredString(role, "id");
			String name = requiredString(role, "name");
			return clientId.isPresent() ? IdentityRole.client(id, name, clientId.get())
					: IdentityRole.realm(id, name);
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static IdentityGroup parseGroup(JsonNode node) {
		ObjectNode group = requireObjectNode(node);
		try {
			return new IdentityGroup(requiredString(group, "id"), requiredString(group, "name"),
					requiredString(group, "path"));
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static String extractLocationId(TransportResponse response) {
		String location = response.headers().getFirst(HttpHeaders.LOCATION);
		if (location == null || location.isBlank()) {
			throw malformed();
		}
		URI uri;
		try {
			uri = URI.create(location.trim());
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
		String path = uri.getPath();
		if (path == null || path.isBlank()) {
			throw malformed();
		}
		while (path.endsWith("/")) {
			path = path.substring(0, path.length() - 1);
		}
		int separator = path.lastIndexOf('/');
		String segment = (separator >= 0) ? path.substring(separator + 1) : path;
		if (segment.isBlank()) {
			throw malformed();
		}
		try {
			return UriUtils.decode(segment, StandardCharsets.UTF_8);
		}
		catch (IllegalArgumentException ex) {
			throw malformed();
		}
	}

	private static JsonNode parseJson(String body) {
		try {
			JsonNode json = JSON.readTree(body);
			if (json == null || json.isMissingNode()) {
				throw malformed();
			}
			return json;
		}
		catch (JacksonException ex) {
			throw malformed();
		}
	}

	private static ObjectNode parseObject(String body) {
		return requireObjectNode(parseJson(body));
	}

	private static ArrayNode parseArray(String body) {
		JsonNode json = parseJson(body);
		if (!json.isArray()) {
			throw malformed();
		}
		return json.asArray();
	}

	private static ObjectNode requireObjectNode(JsonNode node) {
		if (node == null || !node.isObject()) {
			throw malformed();
		}
		return node.asObject();
	}

	private static String requireBody(TransportResponse response) {
		if (response.body() == null || response.body().isBlank()) {
			throw malformed();
		}
		return response.body();
	}

	private static String requiredString(ObjectNode object, String field) {
		JsonNode node = object.get(field);
		if (node == null || !node.isString() || node.stringValue().isBlank()) {
			throw malformed();
		}
		return node.stringValue();
	}

	private static Optional<String> optionalProfileField(ObjectNode user, String field) {
		JsonNode node = user.get(field);
		if (node == null || node.isNull()) {
			return Optional.empty();
		}
		if (!node.isString()) {
			throw malformed();
		}
		String value = node.stringValue();
		return value.isBlank() ? Optional.empty() : Optional.of(value);
	}

	private static boolean booleanOrDefault(ObjectNode object, String field, boolean defaultValue) {
		JsonNode node = object.get(field);
		if (node == null || node.isNull()) {
			return defaultValue;
		}
		if (!node.isBoolean()) {
			throw malformed();
		}
		return node.booleanValue();
	}

	private static String serialize(JsonNode node) {
		try {
			return JSON.writeValueAsString(node);
		}
		catch (JacksonException ex) {
			throw new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
		}
	}

	private static String requireText(String value, String field, int maxLength) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " must not be blank");
		}
		if (value.length() > maxLength) {
			throw new IllegalArgumentException(field + " exceeds maximum length of " + maxLength);
		}
		for (int index = 0; index < value.length(); index++) {
			if (Character.isISOControl(value.charAt(index))) {
				throw new IllegalArgumentException(field + " must not contain control characters");
			}
		}
		return value;
	}

	private static String requireGroupPath(String path) {
		String value = requireText(path, "path", 1024);
		if (!value.startsWith("/") || value.length() < 2 || value.endsWith("/") || value.contains("//")
				|| value.contains("\\")) {
			throw new IllegalArgumentException("path must be a hierarchical path starting with /");
		}
		for (String segment : value.substring(1).split("/")) {
			if (segment.isBlank() || ".".equals(segment) || "..".equals(segment)) {
				throw new IllegalArgumentException("path contains an invalid path segment");
			}
		}
		return value;
	}

	private static SudarshanException malformed() {
		return new SudarshanException(SecurityErrorCode.INTEGRATION_UNAVAILABLE);
	}

	@Override
	public String toString() {
		return "KeycloakIdentityManagementClient[configured=true]";
	}

}
