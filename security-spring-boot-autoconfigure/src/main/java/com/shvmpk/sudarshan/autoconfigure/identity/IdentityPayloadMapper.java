package com.shvmpk.sudarshan.autoconfigure.identity;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.identity.request.GroupDefinitionPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.InviteUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.RegisterUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.RoleDefinitionPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.SyncUserPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.UserMetadataPayload;
import com.shvmpk.sudarshan.autoconfigure.identity.request.UserProfilePayload;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.GroupDefinition;
import com.shvmpk.sudarshan.core.identity.IdentitySyncRequest;
import com.shvmpk.sudarshan.core.identity.RoleDefinition;
import com.shvmpk.sudarshan.core.identity.UserInviteRequest;
import com.shvmpk.sudarshan.core.identity.UserMetadata;
import com.shvmpk.sudarshan.core.identity.UserProfile;
import com.shvmpk.sudarshan.core.identity.UserRegistrationRequest;
import com.shvmpk.sudarshan.core.identity.UserSearchQuery;

/**
 * Converts validated HTTP payloads into immutable identity administration models.
 * Validation failures map to the safe {@code VALIDATION_FAILED} contract without echoing
 * supplied values.
 */
public final class IdentityPayloadMapper {

	private IdentityPayloadMapper() {
	}

	public static UserRegistrationRequest toRegistrationRequest(RegisterUserPayload payload) {
		return convert(() -> new UserRegistrationRequest(toProfile(payload.profile()),
				payload.enabled() == null || payload.enabled(), toMetadata(payload.metadata())));
	}

	public static IdentitySyncRequest toSyncRequest(SyncUserPayload payload) {
		return convert(() -> new IdentitySyncRequest(toProfile(payload.profile()),
				payload.enabled() == null || payload.enabled(), toMetadata(payload.metadata())));
	}

	public static UserInviteRequest toInviteRequest(InviteUserPayload payload) {
		return convert(() -> {
			Optional<URI> redirectUri = (payload.redirectUri() == null) ? Optional.empty()
					: Optional.of(URI.create(payload.redirectUri()));
			Optional<String> clientId = Optional.ofNullable(payload.clientId());
			return new UserInviteRequest(payload.actions(), redirectUri, clientId);
		});
	}

	public static UserProfile toProfile(UserProfilePayload payload) {
		return convert(() -> new UserProfile(payload.username(), Optional.ofNullable(payload.email()),
				Optional.ofNullable(payload.firstName()), Optional.ofNullable(payload.lastName()),
				Boolean.TRUE.equals(payload.emailVerified())));
	}

	public static UserMetadata toMetadata(UserMetadataPayload payload) {
		if (payload == null) {
			return UserMetadata.empty();
		}
		return convert(() -> new UserMetadata(
				payload.attributes() == null ? Map.<String, List<String>>of() : payload.attributes(),
				payload.requiredActions() == null ? Set.of() : payload.requiredActions()));
	}

	public static RoleDefinition toRoleDefinition(RoleDefinitionPayload payload) {
		return convert(() -> new RoleDefinition(payload.name(), Optional.ofNullable(payload.description())));
	}

	public static GroupDefinition toGroupDefinition(GroupDefinitionPayload payload) {
		return convert(() -> new GroupDefinition(payload.name(), Optional.ofNullable(payload.parentGroupId())));
	}

	public static UserSearchQuery toSearchQuery(String username, String email, String search, Boolean enabled,
			boolean exact, int firstResult, int maxResults) {
		return convert(() -> {
			UserSearchQuery.Builder builder = UserSearchQuery.builder();
			if (username != null) {
				builder.username(username);
			}
			if (email != null) {
				builder.email(email);
			}
			if (search != null) {
				builder.search(search);
			}
			if (enabled != null) {
				builder.enabled(enabled);
			}
			return builder.exact(exact).firstResult(firstResult).maxResults(maxResults).build();
		});
	}

	public static String requireGroupPath(String path) {
		return convert(() -> {
			if (path == null) {
				throw new IllegalArgumentException("path must not be null");
			}
			if (path.isBlank() || path.length() < 2 || path.length() > 1024) {
				throw new IllegalArgumentException("path must be a valid hierarchical path");
			}
			for (int index = 0; index < path.length(); index++) {
				if (Character.isISOControl(path.charAt(index))) {
					throw new IllegalArgumentException("path must not contain control characters");
				}
			}
			if (!path.startsWith("/") || path.endsWith("/") || path.contains("//") || path.contains("\\")) {
				throw new IllegalArgumentException("path must start with / without empty segments");
			}
			for (String segment : path.substring(1).split("/")) {
				if (segment.isBlank() || ".".equals(segment) || "..".equals(segment)) {
					throw new IllegalArgumentException("path contains an invalid segment");
				}
			}
			return path;
		});
	}

	private static <T> T convert(java.util.function.Supplier<T> factory) {
		try {
			return factory.get();
		}
		catch (IllegalArgumentException | NullPointerException failure) {
			throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED, failure);
		}
	}

}
