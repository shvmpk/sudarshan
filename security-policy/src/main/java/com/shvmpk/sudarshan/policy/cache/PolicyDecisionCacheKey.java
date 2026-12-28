package com.shvmpk.sudarshan.policy.cache;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;

import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Deterministic, hashed cache key builder for policy decisions.
 *
 * <p>
 * Embeds namespace, epoch version, tenant, application, resource, action, and a SHA-256
 * digest of principal/permissions/attributes so raw identities, attributes, or sensitive
 * values never appear in Redis keys.
 * </p>
 */
public final class PolicyDecisionCacheKey {

	private PolicyDecisionCacheKey() {
	}

	/**
	 * Builds a cache key scoped to {@code tenant}, {@code application}, {@code resource},
	 * {@code action}, and {@code policyVersion}.
	 * @param namespace cache namespace
	 * @param policyVersion current monotonic policy version/epoch
	 * @param request authorization request
	 * @return safe deterministic cache key
	 */
	public static String build(String namespace, long policyVersion, AuthorizationRequest request) {
		if (namespace == null || namespace.isBlank()) {
			throw new IllegalArgumentException("namespace must not be blank");
		}
		if (policyVersion < 0) {
			throw new IllegalArgumentException("policyVersion must not be negative");
		}
		Objects.requireNonNull(request, "request must not be null");
		String tenant = hashShort(request.tenant().map(TenantContext::tenantId).orElse("_global"));
		String app = hashShort(request.applicationId().orElse("_default"));
		String resource = hashShort(request.resource().type() + ":" + request.resource().id().orElse("_any"));
		String action = hashShort(request.action().name());
		String contextDigest = digestContext(request);
		return namespace + ":v" + policyVersion + ":t" + tenant + ":a" + app + ":r" + resource + ":act" + action + ":"
				+ contextDigest;
	}

	private static String digestContext(AuthorizationRequest request) {
		AuthenticationContext principal = request.principal();
		StringBuilder canonical = new StringBuilder();
		canonical.append("sub=").append(principal.subject()).append('\n');
		canonical.append("iss=").append(principal.issuer().orElse("")).append('\n');
		canonical.append("cid=").append(principal.clientId().orElse("")).append('\n');
		canonical.append("roles=").append(new TreeSet<>(principal.roles())).append('\n');
		canonical.append("groups=").append(new TreeSet<>(principal.groups())).append('\n');
		TreeSet<String> permissions = new TreeSet<>();
		for (Permission permission : request.requiredPermissions()) {
			permissions.add(permission.name());
		}
		canonical.append("perms=").append(permissions).append('\n');
		appendMap(canonical, "pAttr", principal.attributes());
		appendMap(canonical, "rAttr", request.attributes());
		return sha256Hex(canonical.toString());
	}

	private static void appendMap(StringBuilder target, String label, Map<String, Object> values) {
		TreeMap<String, String> sorted = new TreeMap<>();
		for (Map.Entry<String, Object> entry : values.entrySet()) {
			sorted.put(entry.getKey(), String.valueOf(entry.getValue()));
		}
		target.append(label).append('=').append(sorted).append('\n');
	}

	private static String hashShort(String value) {
		return sha256Hex(value).substring(0, 16);
	}

	private static String sha256Hex(String value) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException("SHA-256 algorithm unavailable", impossible);
		}
	}

}
