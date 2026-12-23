package com.shvmpk.sudarshan.autoconfigure.identity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.shvmpk.sudarshan.core.identity.AccountStatus;
import com.shvmpk.sudarshan.core.identity.IdentityGroup;
import com.shvmpk.sudarshan.core.identity.IdentityRole;
import com.shvmpk.sudarshan.core.identity.IdentityUser;
import com.shvmpk.sudarshan.core.identity.UserMetadata;
import com.shvmpk.sudarshan.core.identity.UserProfile;

/**
 * Client-facing response projections for identity administration APIs.
 */
public final class IdentityAdminResponses {

	private IdentityAdminResponses() {
	}

	public record UserProfileResponse(String username, String email, String firstName, String lastName,
			boolean emailVerified) {

		public static UserProfileResponse from(UserProfile profile) {
			return new UserProfileResponse(profile.username(), profile.email().orElse(null),
					profile.firstName().orElse(null), profile.lastName().orElse(null), profile.emailVerified());
		}

	}

	public record UserMetadataResponse(Map<String, List<String>> attributes, Set<String> requiredActions) {

		public static UserMetadataResponse from(UserMetadata metadata) {
			Map<String, List<String>> attributes = new LinkedHashMap<>();
			for (Map.Entry<String, List<String>> entry : metadata.attributes().entrySet()) {
				attributes.put(entry.getKey(), List.copyOf(entry.getValue()));
			}
			return new UserMetadataResponse(attributes, Set.copyOf(metadata.requiredActions()));
		}

	}

	public record IdentityUserResponse(String id, UserProfileResponse profile, boolean enabled,
			UserMetadataResponse metadata) {

		public static IdentityUserResponse from(IdentityUser user) {
			return new IdentityUserResponse(user.id(), UserProfileResponse.from(user.profile()), user.enabled(),
					UserMetadataResponse.from(user.metadata()));
		}

	}

	public record AccountStatusResponse(String userId, String username, boolean enabled, boolean emailVerified,
			Set<String> requiredActions) {

		public static AccountStatusResponse from(AccountStatus status) {
			return new AccountStatusResponse(status.userId(), status.username(), status.enabled(),
					status.emailVerified(), Set.copyOf(status.requiredActions()));
		}

	}

	public record IdentityRoleResponse(String id, String name, String clientId) {

		public static IdentityRoleResponse from(IdentityRole role) {
			return new IdentityRoleResponse(role.id(), role.name(), role.clientId().orElse(null));
		}

	}

	public record IdentityGroupResponse(String id, String name, String path) {

		public static IdentityGroupResponse from(IdentityGroup group) {
			return new IdentityGroupResponse(group.id(), group.name(), group.path());
		}

	}

}
