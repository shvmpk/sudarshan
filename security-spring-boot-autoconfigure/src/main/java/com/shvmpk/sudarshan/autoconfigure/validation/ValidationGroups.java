package com.shvmpk.sudarshan.autoconfigure.validation;

/**
 * Jakarta Bean Validation groups for configuration checks.
 *
 * <p>
 * Basic protections are always active and are validated with {@link Basic}. Checks that
 * require settings only when an optional feature is enabled live in that feature's group,
 * so disabled features never require inactive fields, credentials, or external service
 * addresses.
 * </p>
 */
public final class ValidationGroups {

	private ValidationGroups() {
	}

	/** Always-on Basic protections and required Keycloak connection settings. */
	public interface Basic {

	}

	/**
	 * Required only when {@code enterprise.security.identity-management.enabled=true}.
	 */
	public interface IdentityManagement {

	}

	/** Required only when {@code enterprise.security.policy.enabled=true}. */
	public interface Policy {

	}

	/** Required only when {@code enterprise.security.multitenancy.enabled=true}. */
	public interface Multitenancy {

	}

	/** Required only for the {@code token-claims} tenant resolution strategy. */
	public interface MultitenancyTokenClaims {

	}

	/** Required only for the {@code subdomain} tenant resolution strategy. */
	public interface MultitenancySubdomain {

	}

	/** Required only for the {@code header} tenant resolution strategy. */
	public interface MultitenancyHeader {

	}

	/** Required only when {@code enterprise.security.integrations.opa.enabled=true}. */
	public interface OpaIntegration {

	}

	/** Required only when {@code enterprise.security.integrations.redis.enabled=true}. */
	public interface RedisIntegration {

	}

}
