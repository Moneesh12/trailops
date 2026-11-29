-- TrailOps schema v1. Plain SQL; applied in order by `tasks.py migrate`.

CREATE TABLE users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('analyst', 'manager')),
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE problems (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    title TEXT NOT NULL,
    root_cause TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'root_cause_identified', 'closed')),
    created_by BIGINT NOT NULL REFERENCES users (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dedupe_key TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('single', 'chain')),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    first_event_time TIMESTAMPTZ NOT NULL,
    last_event_time TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'investigating', 'resolved', 'closed')),
    assignee BIGINT REFERENCES users (id),
    problem_id BIGINT REFERENCES problems (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX incidents_status_idx ON incidents (status);
CREATE INDEX incidents_severity_idx ON incidents (severity);
CREATE INDEX incidents_created_at_idx ON incidents (created_at DESC);
CREATE INDEX incidents_problem_idx ON incidents (problem_id);

CREATE TABLE incident_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES incidents (id),
    event_id TEXT NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    event_name TEXT NOT NULL,
    event_source TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    UNIQUE (incident_id, event_id)
);

CREATE TABLE incident_notes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES incidents (id),
    author BIGINT NOT NULL REFERENCES users (id),
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX incident_notes_incident_idx ON incident_notes (incident_id);

CREATE TABLE changes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT REFERENCES incidents (id),
    problem_id BIGINT REFERENCES problems (id),
    action_type TEXT NOT NULL CHECK (action_type IN ('deactivate_access_key')),
    target_user TEXT NOT NULL,
    target_access_key_id TEXT NOT NULL,
    justification TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'proposed'
        CHECK (status IN ('proposed', 'approved', 'rejected', 'executed', 'failed')),
    proposed_by BIGINT NOT NULL REFERENCES users (id),
    decided_by BIGINT REFERENCES users (id),
    decision_reason TEXT,
    executed_at TIMESTAMPTZ,
    result TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (incident_id IS NOT NULL OR problem_id IS NOT NULL)
);
CREATE INDEX changes_status_idx ON changes (status);

-- Audit log: written only through app.db.audit.append_audit, in the caller's transaction.
CREATE TABLE audit_log (
    seq BIGINT PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL,
    old_value JSONB,
    new_value JSONB,
    reason TEXT NOT NULL
);
CREATE INDEX audit_log_entity_idx ON audit_log (entity);

CREATE FUNCTION audit_log_block_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_block_mutation();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_block_mutation();

-- Application role: no password here (never in git). `tasks.py migrate` sets it from APP_DB_PASSWORD.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'trailops_app') THEN
        CREATE ROLE trailops_app LOGIN;
    END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON users, problems, incidents, incident_events,
    incident_notes, changes TO trailops_app;
GRANT SELECT, INSERT ON audit_log TO trailops_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trailops_app;
GRANT SELECT, INSERT ON schema_migrations TO trailops_app;
