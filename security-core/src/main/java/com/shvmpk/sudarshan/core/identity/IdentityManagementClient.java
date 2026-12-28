package com.shvmpk.sudarshan.core.identity;

import java.util.List;
import java.util.Optional;

/**
 * Typed, framework-facing identity management administration SPI.
 *
 * <p>
 * Identity master data (users, credentials, roles, and groups) stays in the configured
 * identity provider; implementations wrap supported provider administration APIs so the
 * rest of the framework is not coupled to a provider client library. Implementations must
 * never log, expose, or embed credentials, access tokens, or unnecessary personal data in
 * exceptions, and must fail with safe
 * {@link com.shvmpk.sudarshan.core.error.SudarshanException} errors on provider failures.
 * </p>
 *
 * <p>
 * Operations validate inputs locally, fail closed when the provider is unavailable or
 * denies access, and return immutable values. Lookup methods return
 * {@link Optional#empty()} when no matching identity exists; retrieval and mutation
 * methods report missing identities as
 * {@link com.shvmpk.sudarshan.core.error.SecurityErrorCode#NOT_FOUND}.
 * </p>
 */
public interface IdentityManagementClient {

	/**
	 * Registers a new user in the identity provider.
	 * @param request registration request
	 * @return created user
	 */
	IdentityUser registerUser(UserRegistrationRequest request);

	/**
	 * Triggers the identity provider's required-actions email workflow for an existing
	 * user (invitation, password setup, or email verification).
	 * @param userId identity-provider user identifier
	 * @param request invite/action request
	 */
	void inviteUser(String userId, UserInviteRequest request);

	/**
	 * Looks up a user by identity-provider identifier.
	 * @param userId identity-provider user identifier
	 * @return matching user, or empty when absent
	 */
	Optional<IdentityUser> findUserById(String userId);

	/**
	 * Looks up a user by exact username.
	 * @param username username to look up
	 * @return matching user, or empty when absent
	 */
	Optional<IdentityUser> findUserByUsername(String username);

	/**
	 * Searches users using bounded criteria.
	 * @param query immutable lookup criteria
	 * @return matching users
	 */
	List<IdentityUser> searchUsers(UserSearchQuery query);

	/**
	 * Retrieves a user's profile.
	 * @param userId identity-provider user identifier
	 * @return current profile
	 */
	UserProfile getUserProfile(String userId);

	/**
	 * Replaces a user's profile fields while preserving metadata and state.
	 * @param userId identity-provider user identifier
	 * @param profile desired profile
	 * @return persisted profile
	 */
	UserProfile updateUserProfile(String userId, UserProfile profile);

	/**
	 * Activates a user account.
	 * @param userId identity-provider user identifier
	 */
	void activateUser(String userId);

	/**
	 * Deactivates a user account.
	 * @param userId identity-provider user identifier
	 */
	void deactivateUser(String userId);

	/**
	 * Retrieves account status and pending required actions.
	 * @param userId identity-provider user identifier
	 * @return account status snapshot
	 */
	AccountStatus getAccountStatus(String userId);

	/**
	 * Retrieves user attributes and required actions.
	 * @param userId identity-provider user identifier
	 * @return current metadata
	 */
	UserMetadata getUserMetadata(String userId);

	/**
	 * Replaces user attributes and required actions without changing profile or enabled
	 * state.
	 * @param userId identity-provider user identifier
	 * @param metadata desired metadata
	 * @return persisted metadata
	 */
	UserMetadata updateUserMetadata(String userId, UserMetadata metadata);

	/**
	 * Lists roles currently assigned to a user, including realm and client roles.
	 * @param userId identity-provider user identifier
	 * @return assigned roles
	 */
	List<IdentityRole> getUserRoles(String userId);

	/**
	 * Creates a realm role.
	 * @param definition role definition
	 * @return created role
	 */
	IdentityRole createRealmRole(RoleDefinition definition);

	/**
	 * Deletes a realm role.
	 * @param roleName realm role name
	 */
	void deleteRealmRole(String roleName);

	/**
	 * Looks up a realm role by name.
	 * @param roleName realm role name
	 * @return matching role, or empty when absent
	 */
	Optional<IdentityRole> findRealmRole(String roleName);

	/**
	 * Creates a client role.
	 * @param clientId client identifier
	 * @param definition role definition
	 * @return created role
	 */
	IdentityRole createClientRole(String clientId, RoleDefinition definition);

	/**
	 * Deletes a client role.
	 * @param clientId client identifier
	 * @param roleName client role name
	 */
	void deleteClientRole(String clientId, String roleName);

	/**
	 * Looks up a client role by name.
	 * @param clientId client identifier
	 * @param roleName role name
	 * @return matching role, or empty when the client or role is absent
	 */
	Optional<IdentityRole> findClientRole(String clientId, String roleName);

	/**
	 * Assigns a realm role to a user.
	 * @param userId identity-provider user identifier
	 * @param roleName realm role name
	 */
	void assignRealmRole(String userId, String roleName);

	/**
	 * Removes a realm role from a user.
	 * @param userId identity-provider user identifier
	 * @param roleName realm role name
	 */
	void removeRealmRole(String userId, String roleName);

	/**
	 * Assigns a client role to a user.
	 * @param userId identity-provider user identifier
	 * @param clientId client identifier
	 * @param roleName client role name
	 */
	void assignClientRole(String userId, String clientId, String roleName);

	/**
	 * Removes a client role from a user.
	 * @param userId identity-provider user identifier
	 * @param clientId client identifier
	 * @param roleName client role name
	 */
	void removeClientRole(String userId, String clientId, String roleName);

	/**
	 * Lists groups a user is a direct member of.
	 * @param userId identity-provider user identifier
	 * @return group memberships
	 */
	List<IdentityGroup> getUserGroups(String userId);

	/**
	 * Creates a top-level or nested group.
	 * @param definition group definition
	 * @return created group
	 */
	IdentityGroup createGroup(GroupDefinition definition);

	/**
	 * Deletes a group.
	 * @param groupId group identifier
	 */
	void deleteGroup(String groupId);

	/**
	 * Looks up a group by full hierarchical path.
	 * @param path group path starting with {@code /}
	 * @return matching group, or empty when absent
	 */
	Optional<IdentityGroup> findGroupByPath(String path);

	/**
	 * Adds a user to a group.
	 * @param userId identity-provider user identifier
	 * @param groupId group identifier
	 */
	void assignGroup(String userId, String groupId);

	/**
	 * Removes a user from a group.
	 * @param userId identity-provider user identifier
	 * @param groupId group identifier
	 */
	void removeGroup(String userId, String groupId);

	/**
	 * Creates or updates a user by username so profile, state, and metadata match the
	 * supplied authoritative identity data.
	 * @param request synchronization request
	 * @return synchronized user
	 */
	IdentityUser syncUser(IdentitySyncRequest request);

	/**
	 * Deletes a user from the identity provider.
	 * @param userId identity-provider user identifier
	 */
	void deleteUser(String userId);

}
