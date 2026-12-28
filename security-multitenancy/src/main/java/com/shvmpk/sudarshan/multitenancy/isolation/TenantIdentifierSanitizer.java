package com.shvmpk.sudarshan.multitenancy.isolation;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Strict validator and sanitizer for tenant-scoped SQL schema names and database routing
 * identifiers.
 *
 * <p>
 * Prevents SQL injection and reserved-name collisions when constructing PostgreSQL
 * schemas or database routing keys.
 * </p>
 */
public final class TenantIdentifierSanitizer {

	private static final Pattern SAFE_SQL_IDENTIFIER = Pattern.compile("^[a-z][a-z0-9_]{0,62}$");

	private TenantIdentifierSanitizer() {
	}

	/**
	 * Validates an explicit SQL schema name.
	 * @param schemaName schema name
	 * @return validated lowercase schema name
	 */
	public static String requireSqlIdentifier(String schemaName) {
		if (schemaName == null || schemaName.isBlank()) {
			throw new IllegalArgumentException("SQL identifier must not be blank");
		}
		String candidate = schemaName.trim().toLowerCase(Locale.ROOT);
		if (!SAFE_SQL_IDENTIFIER.matcher(candidate).matches()) {
			throw new IllegalArgumentException("SQL identifier must match ^[a-z][a-z0-9_]{0,62}$");
		}
		if ("pg_catalog".equals(candidate) || "information_schema".equals(candidate) || candidate.startsWith("pg_")) {
			throw new IllegalArgumentException("reserved PostgreSQL schema identifier is not permitted");
		}
		return candidate;
	}

	/**
	 * Derives a deterministic, injection-safe schema name from a tenant ID.
	 * @param tenantId canonical tenant identifier
	 * @return safe schema name prefixed with {@code tenant_}
	 */
	public static String deriveSchemaName(String tenantId) {
		if (tenantId == null || tenantId.isBlank()) {
			throw new IllegalArgumentException("tenantId must not be blank");
		}
		String normalized = tenantId.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_");
		normalized = normalized.replaceAll("^_+|_+$", "");
		if (normalized.isEmpty()) {
			throw new IllegalArgumentException("tenantId contains no valid identifier characters");
		}
		String candidate = "tenant_" + normalized;
		if (candidate.length() > 63) {
			candidate = candidate.substring(0, 63);
		}
		return requireSqlIdentifier(candidate);
	}

}
