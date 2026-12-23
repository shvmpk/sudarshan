package com.shvmpk.sudarshan.autoconfigure.identity.web;

import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.AccountStatusResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.IdentityGroupResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.IdentityRoleResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.IdentityUserResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.UserMetadataResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.UserProfileResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityPayloadMapper;
import com.shvmpk.sudarshan.autoconfigure.identity.request.InviteUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.RegisterUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.SyncUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.UserMetadataPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.UserProfilePayload;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationOperation;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * <p>Registered by conditional auto-configuration. The matching class-level
 * conditions keep component scans from creating the controller while identity
 * management is disabled or outside a servlet web application.</p>
 *
 * Secured administrative APIs for identity-provider user operations.
 */
@RestController
@Validated
@RequestMapping("/api/admin/identity/users")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "enterprise.security.identity-management", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
public class IdentityUserAdminController {

	private final IdentityAdministrationExecutor executor;

	public IdentityUserAdminController(IdentityAdministrationExecutor executor) {
		this.executor = executor;
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	public IdentityUserResponse registerUser(Authentication authentication, HttpServletRequest request,
			@Valid @RequestBody RegisterUserPayload payload) {
		return this.executor.executeWithResultTarget(IdentityAdministrationOperation.USER_REGISTER, authentication,
				request, user -> user == null ? null : user.id(),
				() -> IdentityUserResponse.from(this.executor.client()
					.registerUser(IdentityPayloadMapper.toRegistrationRequest(payload))));
	}

	@PostMapping("/{userId}/invite")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void inviteUser(@PathVariable String userId, Authentication authentication, HttpServletRequest request,
			@Valid @RequestBody InviteUserPayload payload) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_INVITE, authentication, request, userId,
				() -> this.executor.client()
					.inviteUser(userId, IdentityPayloadMapper.toInviteRequest(payload)));
	}

	@GetMapping("/{userId}")
	public IdentityUserResponse findUserById(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_FIND_BY_ID, authentication, request, userId,
				() -> IdentityUserResponse.from(this.executor.client()
					.findUserById(userId)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND))));
	}

	@GetMapping("/by-username/{username}")
	public IdentityUserResponse findUserByUsername(@PathVariable String username, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_FIND_BY_USERNAME, authentication, request,
				username,
				() -> IdentityUserResponse.from(this.executor.client()
					.findUserByUsername(username)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND))));
	}

	@GetMapping
	public List<IdentityUserResponse> searchUsers(Authentication authentication, HttpServletRequest request,
			@RequestParam(required = false) String username, @RequestParam(required = false) String email,
			@RequestParam(required = false) String search, @RequestParam(required = false) Boolean enabled,
			@RequestParam(defaultValue = "false") boolean exact,
			@RequestParam(defaultValue = "0") int first,
			@RequestParam(defaultValue = "100") int max) {
		return this.executor.execute(IdentityAdministrationOperation.USER_SEARCH, authentication, request, null,
				() -> this.executor.client()
					.searchUsers(IdentityPayloadMapper.toSearchQuery(username, email, search, enabled, exact, first,
							max))
					.stream()
					.map(IdentityUserResponse::from)
					.toList());
	}

	@GetMapping("/{userId}/profile")
	public UserProfileResponse getUserProfile(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_PROFILE_READ, authentication, request,
				userId, () -> UserProfileResponse.from(this.executor.client().getUserProfile(userId)));
	}

	@PutMapping("/{userId}/profile")
	public UserProfileResponse updateUserProfile(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request, @Valid @RequestBody UserProfilePayload payload) {
		return this.executor.execute(IdentityAdministrationOperation.USER_PROFILE_UPDATE, authentication, request,
				userId, () -> UserProfileResponse.from(this.executor.client()
					.updateUserProfile(userId, IdentityPayloadMapper.toProfile(payload))));
	}

	@PostMapping("/{userId}/activate")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void activateUser(@PathVariable String userId, Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_ACTIVATE, authentication, request, userId,
				() -> this.executor.client().activateUser(userId));
	}

	@PostMapping("/{userId}/deactivate")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void deactivateUser(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_DEACTIVATE, authentication, request, userId,
				() -> this.executor.client().deactivateUser(userId));
	}

	@GetMapping("/{userId}/status")
	public AccountStatusResponse getAccountStatus(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_STATUS_READ, authentication, request,
				userId, () -> AccountStatusResponse.from(this.executor.client().getAccountStatus(userId)));
	}

	@GetMapping("/{userId}/metadata")
	public UserMetadataResponse getUserMetadata(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_METADATA_READ, authentication, request,
				userId, () -> UserMetadataResponse.from(this.executor.client().getUserMetadata(userId)));
	}

	@PutMapping("/{userId}/metadata")
	public UserMetadataResponse updateUserMetadata(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request, @Valid @RequestBody UserMetadataPayload payload) {
		return this.executor.execute(IdentityAdministrationOperation.USER_METADATA_UPDATE, authentication, request,
				userId, () -> UserMetadataResponse.from(this.executor.client()
					.updateUserMetadata(userId, IdentityPayloadMapper.toMetadata(payload))));
	}

	@GetMapping("/{userId}/roles")
	public List<IdentityRoleResponse> getUserRoles(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_ROLES_READ, authentication, request,
				userId, () -> this.executor.client()
					.getUserRoles(userId)
					.stream()
					.map(IdentityRoleResponse::from)
					.toList());
	}

	@PutMapping("/{userId}/roles/realm/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void assignRealmRole(@PathVariable String userId, @PathVariable String roleName,
			Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_ROLE_ASSIGN_REALM, authentication, request,
				userId, () -> this.executor.client().assignRealmRole(userId, roleName));
	}

	@DeleteMapping("/{userId}/roles/realm/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void removeRealmRole(@PathVariable String userId, @PathVariable String roleName,
			Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_ROLE_REMOVE_REALM, authentication, request,
				userId, () -> this.executor.client().removeRealmRole(userId, roleName));
	}

	@PutMapping("/{userId}/roles/clients/{clientId}/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void assignClientRole(@PathVariable String userId, @PathVariable String clientId,
			@PathVariable String roleName, Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_ROLE_ASSIGN_CLIENT, authentication, request,
				userId, () -> this.executor.client().assignClientRole(userId, clientId, roleName));
	}

	@DeleteMapping("/{userId}/roles/clients/{clientId}/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void removeClientRole(@PathVariable String userId, @PathVariable String clientId,
			@PathVariable String roleName, Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_ROLE_REMOVE_CLIENT, authentication, request,
				userId, () -> this.executor.client().removeClientRole(userId, clientId, roleName));
	}

	@GetMapping("/{userId}/groups")
	public List<IdentityGroupResponse> getUserGroups(@PathVariable String userId, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.USER_GROUPS_READ, authentication, request,
				userId, () -> this.executor.client()
					.getUserGroups(userId)
					.stream()
					.map(IdentityGroupResponse::from)
					.toList());
	}

	@PutMapping("/{userId}/groups/{groupId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void assignGroup(@PathVariable String userId, @PathVariable String groupId, Authentication authentication,
			HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_GROUP_ASSIGN, authentication, request, userId,
				() -> this.executor.client().assignGroup(userId, groupId));
	}

	@DeleteMapping("/{userId}/groups/{groupId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void removeGroup(@PathVariable String userId, @PathVariable String groupId, Authentication authentication,
			HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_GROUP_REMOVE, authentication, request, userId,
				() -> this.executor.client().removeGroup(userId, groupId));
	}

	@PutMapping("/sync")
	public IdentityUserResponse syncUser(Authentication authentication, HttpServletRequest request,
			@Valid @RequestBody SyncUserPayload payload) {
		return this.executor.executeWithResultTarget(IdentityAdministrationOperation.USER_SYNC, authentication,
				request, user -> user == null ? null : user.id(),
				() -> IdentityUserResponse.from(this.executor.client()
					.syncUser(IdentityPayloadMapper.toSyncRequest(payload))));
	}

	@DeleteMapping("/{userId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void deleteUser(@PathVariable String userId, Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.USER_DELETE, authentication, request, userId,
				() -> this.executor.client().deleteUser(userId));
	}

}
