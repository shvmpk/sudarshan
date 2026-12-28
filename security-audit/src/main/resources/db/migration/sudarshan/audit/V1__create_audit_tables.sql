-- Feature-scoped Sudarshan append-only, hash-chained audit event schema.
-- Applied only when enterprise.security.audit.enabled=true and audit.persistent=true.
--
-- Production hardening guidance:
--   Grant runtime DB roles only INSERT and SELECT on sudarshan_audit_events,
--   and UPDATE on sudarshan_audit_chain_head (no DELETE/TRUNCATE/UPDATE on events).
--   Retention purges should run under a separate restricted maintenance role.

CREATE TABLE sudarshan_audit_chain_head (
    chain_id        VARCHAR(64)  PRIMARY KEY,
    last_sequence   BIGINT       NOT NULL CHECK (last_sequence >= 0),
    last_hash       VARCHAR(64)  NOT NULL CHECK (length(last_hash) = 64),
    updated_at      TIMESTAMPTZ  NOT NULL
);

INSERT INTO sudarshan_audit_chain_head (chain_id, last_sequence, last_hash, updated_at)
VALUES ('default', 0, '0000000000000000000000000000000000000000000000000000000000000000', NOW());

CREATE TABLE sudarshan_audit_events (
    event_id        VARCHAR(128) PRIMARY KEY,
    chain_sequence  BIGINT       NOT NULL UNIQUE CHECK (chain_sequence >= 1),
    occurred_at     TIMESTAMPTZ  NOT NULL,
    actor_id        VARCHAR(512),
    target          VARCHAR(1024),
    tenant_id       VARCHAR(255),
    application_id  VARCHAR(255),
    category        VARCHAR(64)  NOT NULL,
    action          VARCHAR(256) NOT NULL,
    outcome         VARCHAR(32)  NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED', 'ERROR')),
    source_ip       VARCHAR(64),
    correlation_id  VARCHAR(128),
    metadata_json   TEXT         NOT NULL DEFAULT '{}',
    previous_hash   VARCHAR(64)  NOT NULL CHECK (length(previous_hash) = 64),
    record_hash     VARCHAR(64)  NOT NULL CHECK (length(record_hash) = 64)
);

CREATE INDEX idx_sudarshan_audit_tenant_time
    ON sudarshan_audit_events (tenant_id, occurred_at DESC);

CREATE INDEX idx_sudarshan_audit_category_outcome
    ON sudarshan_audit_events (category, outcome);

CREATE INDEX idx_sudarshan_audit_correlation
    ON sudarshan_audit_events (correlation_id);
