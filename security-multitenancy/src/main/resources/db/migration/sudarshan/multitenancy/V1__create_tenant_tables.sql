-- Feature-scoped Sudarshan tenant registry schema.
-- Applied only when enterprise.security.multitenancy.enabled=true and a datasource is configured.

CREATE TABLE sudarshan_tenants (
    tenant_id       VARCHAR(255) PRIMARY KEY,
    display_name    VARCHAR(255) NOT NULL,
    status          VARCHAR(32)  NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DEACTIVATED')),
    realm_name      VARCHAR(255),
    client_id       VARCHAR(255),
    idp_alias       VARCHAR(255),
    isolation_mode  VARCHAR(32)  NOT NULL CHECK (isolation_mode IN ('SHARED_SCHEMA', 'SCHEMA_PER_TENANT', 'DATABASE_PER_TENANT')),
    isolation_key   VARCHAR(255) NOT NULL,
    config_json     TEXT         NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ  NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL,
    CONSTRAINT chk_sudarshan_tenants_id_non_blank CHECK (length(trim(tenant_id)) > 0),
    CONSTRAINT chk_sudarshan_tenants_name_non_blank CHECK (length(trim(display_name)) > 0),
    CONSTRAINT chk_sudarshan_tenants_isolation_key_non_blank CHECK (length(trim(isolation_key)) > 0)
);

CREATE INDEX idx_sudarshan_tenants_status ON sudarshan_tenants (status);
CREATE UNIQUE INDEX uq_sudarshan_tenants_isolation_key
    ON sudarshan_tenants (isolation_mode, isolation_key)
    WHERE isolation_mode <> 'SHARED_SCHEMA';
