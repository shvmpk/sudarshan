-- Feature-scoped Sudarshan policy persistence schema.
-- Applied only when enterprise.security.policy.enabled=true and policy.storage=jpa.

CREATE TABLE sudarshan_policies (
    policy_id       VARCHAR(255) PRIMARY KEY,
    tenant_id       VARCHAR(255),
    application_id  VARCHAR(255),
    active_version  BIGINT,
    latest_version  BIGINT       NOT NULL DEFAULT 0 CHECK (latest_version >= 0),
    updated_at      TIMESTAMPTZ  NOT NULL,
    CONSTRAINT chk_sudarshan_policies_id_non_blank CHECK (length(trim(policy_id)) > 0),
    CONSTRAINT chk_sudarshan_policies_tenant_non_blank CHECK (tenant_id IS NULL OR length(trim(tenant_id)) > 0),
    CONSTRAINT chk_sudarshan_policies_app_non_blank CHECK (application_id IS NULL OR length(trim(application_id)) > 0),
    CONSTRAINT chk_sudarshan_policies_active_version_positive CHECK (active_version IS NULL OR active_version >= 1)
);

CREATE INDEX idx_sudarshan_policies_scope
    ON sudarshan_policies (tenant_id, application_id);

CREATE TABLE sudarshan_policy_versions (
    id                 BIGSERIAL    PRIMARY KEY,
    policy_id          VARCHAR(255) NOT NULL REFERENCES sudarshan_policies (policy_id) ON DELETE CASCADE,
    version            BIGINT       NOT NULL CHECK (version >= 1),
    name               VARCHAR(255) NOT NULL,
    tenant_id          VARCHAR(255),
    application_id     VARCHAR(255),
    priority           INTEGER      NOT NULL,
    effect             VARCHAR(16)  NOT NULL CHECK (effect IN ('ALLOW', 'DENY')),
    specification_json TEXT         NOT NULL CHECK (length(trim(specification_json)) > 0),
    active             BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at         TIMESTAMPTZ  NOT NULL,
    CONSTRAINT uq_sudarshan_policy_version UNIQUE (policy_id, version),
    CONSTRAINT chk_sudarshan_policy_versions_name_non_blank CHECK (length(trim(name)) > 0),
    CONSTRAINT chk_sudarshan_policy_versions_tenant_non_blank CHECK (tenant_id IS NULL OR length(trim(tenant_id)) > 0),
    CONSTRAINT chk_sudarshan_policy_versions_app_non_blank CHECK (application_id IS NULL OR length(trim(application_id)) > 0)
);

CREATE UNIQUE INDEX uq_sudarshan_policy_active_version
    ON sudarshan_policy_versions (policy_id)
    WHERE active = TRUE;

CREATE INDEX idx_sudarshan_policy_versions_active_scope
    ON sudarshan_policy_versions (tenant_id, application_id)
    WHERE active = TRUE;
