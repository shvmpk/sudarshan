package com.shvmpk.sudarshan.multitenancy.isolation;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

import javax.sql.DataSource;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationMode;
import com.shvmpk.sudarshan.core.tenant.TenantIsolationStrategy;

/**
 * Schema-per-tenant isolation adapter for PostgreSQL.
 *
 * <p>
 * Validates every schema name strictly via {@link TenantIdentifierSanitizer}, provisions
 * isolated schemas safely, and binds {@code search_path} on JDBC connections using
 * PostgreSQL's parameterized {@code set_config('search_path', ?, false)} so tenant values
 * cannot inject SQL.
 * </p>
 */
public final class SchemaPerTenantIsolationStrategy implements TenantIsolationStrategy {

	private final Map<String, String> explicitSchemas = new ConcurrentHashMap<>();

	@Override
	public TenantIsolationMode mode() {
		return TenantIsolationMode.SCHEMA_PER_TENANT;
	}

	/**
	 * Registers an explicit validated schema name for a tenant.
	 * @param tenantId tenant identifier
	 * @param schemaName validated PostgreSQL schema name
	 */
	public void registerSchema(String tenantId, String schemaName) {
		Objects.requireNonNull(tenantId, "tenantId must not be null");
		this.explicitSchemas.put(tenantId, TenantIdentifierSanitizer.requireSqlIdentifier(schemaName));
	}

	@Override
	public String resolveIsolationKey(TenantContext tenant) {
		Objects.requireNonNull(tenant, "tenant must not be null");
		String explicit = this.explicitSchemas.get(tenant.tenantId());
		return (explicit != null) ? explicit : TenantIdentifierSanitizer.deriveSchemaName(tenant.tenantId());
	}

	/**
	 * Sets the connection's PostgreSQL {@code search_path} to the tenant's isolated
	 * schema (with no fallback to {@code public} unless explicitly provisioned by the
	 * caller).
	 * @param connection JDBC connection
	 * @param tenant validated tenant context
	 */
	public void applySearchPath(Connection connection, TenantContext tenant) {
		Objects.requireNonNull(connection, "connection must not be null");
		String schema = resolveIsolationKey(tenant);
		try (PreparedStatement statement = connection.prepareStatement("SELECT set_config('search_path', ?, false)")) {
			statement.setString(1, schema);
			statement.execute();
		}
		catch (SQLException failure) {
			throw new SudarshanException(SecurityErrorCode.TENANT_ACCESS_DENIED, failure);
		}
	}

	/**
	 * Creates the tenant's isolated PostgreSQL schema if it does not exist.
	 * @param dataSource administrative data source
	 * @param tenant validated tenant context
	 * @return validated schema name
	 */
	public String provisionSchema(DataSource dataSource, TenantContext tenant) {
		Objects.requireNonNull(dataSource, "dataSource must not be null");
		String schema = TenantIdentifierSanitizer.requireSqlIdentifier(resolveIsolationKey(tenant));
		try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
			statement.execute("CREATE SCHEMA IF NOT EXISTS \"" + schema + "\"");
			return schema;
		}
		catch (SQLException failure) {
			throw new SudarshanException(SecurityErrorCode.INTERNAL_ERROR, failure);
		}
	}

}
