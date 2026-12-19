package com.shvmpk.sudarshan.autoconfigure.config;

import java.util.Objects;

import com.shvmpk.sudarshan.autoconfigure.validation.ValidationGroups;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Multi-tenancy settings bound from {@code enterprise.security.multitenancy.*}.
 *
 * <p>Tenant identifiers supplied by clients are never trusted directly; the
 * selected resolution strategy must validate them against the authenticated
 * identity and authorized tenant membership.</p>
 */
@ConfigurationProperties(prefix = "enterprise.security.multitenancy")
public class MultitenancyProperties {

	/**
	 * Supported tenant resolution strategies.
	 */
	public enum Strategy {

		/** Validated JWT claim resolution. */
		TOKEN_CLAIMS,

		/** Subdomain-based resolution validated against authenticated identity. */
		SUBDOMAIN,

		/** Request header resolution validated against authenticated identity. */
		HEADER,

		/** Application-provided {@code TenantResolver} bean. */
		CUSTOM
	}

	/**
	 * Enables multi-tenancy. Disabled by default.
	 */
	private boolean enabled = false;

	/**
	 * Tenant resolution strategy. Has no implicit default; required when
	 * multi-tenancy is enabled. Supported values: token-claims, subdomain,
	 * header, custom.
	 */
	@NotNull(groups = ValidationGroups.Multitenancy.class,
			message = ValidationMessages.MULTITENANCY_STRATEGY_REQUIRED)
	private Strategy strategy;

	/**
	 * Tenant data isolation strategy. Defaults to shared schema with a
	 * mandatory tenant discriminator. Supported values: shared-schema,
	 * schema-per-tenant, database-per-tenant.
	 */
	private TenantIsolationMode isolation = TenantIsolationMode.SHARED_SCHEMA;

	/**
	 * Enforces tenant isolation for framework-owned data. This value must
	 * remain {@code true}; cross-tenant isolation cannot be disabled.
	 */
	@AssertTrue(groups = ValidationGroups.Basic.class,
			message = ValidationMessages.MULTITENANCY_ISOLATION_ENFORCEMENT_LOCKED)
	private boolean enforceIsolation = true;

	/**
	 * Validated token claim carrying the tenant identifier. Required only for
	 * the {@code token-claims} strategy.
	 */
	@NotBlank(groups = ValidationGroups.MultitenancyTokenClaims.class,
			message = ValidationMessages.MULTITENANCY_CLAIM_NAME_REQUIRED)
	private String claimName;

	/**
	 * Request header carrying the tenant identifier. Required only for the
	 * {@code header} strategy; values are validated against authenticated
	 * identity before use.
	 */
	@NotBlank(groups = ValidationGroups.MultitenancyHeader.class,
			message = ValidationMessages.MULTITENANCY_HEADER_NAME_REQUIRED)
	private String headerName;

	/**
	 * Base domain used to derive tenant subdomains. Required only for the
	 * {@code subdomain} strategy.
	 */
	@NotBlank(groups = ValidationGroups.MultitenancySubdomain.class,
			message = ValidationMessages.MULTITENANCY_BASE_DOMAIN_REQUIRED)
	private String baseDomain;

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public Strategy getStrategy() {
		return strategy;
	}

	public void setStrategy(Strategy strategy) {
		this.strategy = strategy;
	}

	public TenantIsolationMode getIsolation() {
		return isolation;
	}

	public void setIsolation(TenantIsolationMode isolation) {
		this.isolation = Objects.requireNonNull(isolation, "isolation must not be null");
	}

	public boolean isEnforceIsolation() {
		return enforceIsolation;
	}

	public void setEnforceIsolation(boolean enforceIsolation) {
		this.enforceIsolation = enforceIsolation;
	}

	public String getClaimName() {
		return claimName;
	}

	public void setClaimName(String claimName) {
		this.claimName = claimName;
	}

	public String getHeaderName() {
		return headerName;
	}

	public void setHeaderName(String headerName) {
		this.headerName = headerName;
	}

	public String getBaseDomain() {
		return baseDomain;
	}

	public void setBaseDomain(String baseDomain) {
		this.baseDomain = baseDomain;
	}

	@Override
	public String toString() {
		return "MultitenancyProperties[enabled=" + enabled
				+ ", strategy=" + strategy
				+ ", isolation=" + isolation
				+ ", enforceIsolation=" + enforceIsolation
				+ ", claimNameConfigured=" + (claimName != null && !claimName.isBlank())
				+ ", headerNameConfigured=" + (headerName != null && !headerName.isBlank())
				+ ", baseDomainConfigured=" + (baseDomain != null && !baseDomain.isBlank()) + "]";
	}
}
