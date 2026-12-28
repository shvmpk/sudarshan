package com.shvmpk.sudarshan.multitenancy.resolution;

import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.internal.ImmutableData;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantResolver;

/**
 * Resolves a single-label tenant subdomain under a configured base domain and validates
 * membership against the authenticated identity.
 *
 * <p>
 * Rejects multi-level spoofing (e.g. {@code evil.tenant-a.base.example}), mismatched
 * domains, bare base domains, invalid DNS labels, and unauthorized tenants.
 * </p>
 */
public final class SubdomainTenantResolver implements TenantResolver {

	private static final Pattern DNS_LABEL = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");

	private final String baseDomainSuffix;

	private final TenantMembershipValidator membershipValidator;

	public SubdomainTenantResolver(String baseDomain, TenantMembershipValidator membershipValidator) {
		String raw = ImmutableData.requireText(baseDomain, "baseDomain", 253).trim().toLowerCase(Locale.ROOT);
		if (raw.startsWith(".")) {
			raw = raw.substring(1);
		}
		if (raw.endsWith(".")) {
			raw = raw.substring(0, raw.length() - 1);
		}
		if (raw.isEmpty() || raw.contains("..") || raw.contains("/") || raw.contains(":")) {
			throw new IllegalArgumentException("baseDomain must be a valid domain name");
		}
		this.baseDomainSuffix = "." + raw;
		this.membershipValidator = Objects.requireNonNull(membershipValidator, "membershipValidator must not be null");
	}

	@Override
	public Optional<TenantContext> resolve(TenantResolutionRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		Optional<String> hostOpt = request.host();
		if (hostOpt.isEmpty()) {
			return Optional.empty();
		}
		String host = stripPort(hostOpt.get().trim().toLowerCase(Locale.ROOT));
		if (host.endsWith(".")) {
			host = host.substring(0, host.length() - 1);
		}
		if (!host.endsWith(this.baseDomainSuffix)) {
			return Optional.empty();
		}
		String subdomain = host.substring(0, host.length() - this.baseDomainSuffix.length());
		if (subdomain.isEmpty() || subdomain.contains(".") || !DNS_LABEL.matcher(subdomain).matches()) {
			throw new SudarshanException(SecurityErrorCode.TENANT_RESOLUTION_FAILED);
		}
		TenantContext candidate = TenantContext.of(subdomain);
		AuthenticationContext authentication = request.authentication()
			.orElseThrow(() -> new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED));
		if (!this.membershipValidator.isMember(authentication, candidate)) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED);
		}
		return Optional.of(candidate);
	}

	private static String stripPort(String host) {
		int colon = host.lastIndexOf(':');
		if (colon > 0 && !host.startsWith("[")) {
			return host.substring(0, colon);
		}
		return host;
	}

}
