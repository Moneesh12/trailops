-- Part 15: detection rules as change-managed artifacts.
-- rule_versions: every version of every rule (append-only content; only `status` moves forward).
-- rule_backtests: stored backtest results (append-only).
-- rule_publications: attempts to publish the active ruleset to the RuleStore (file / S3), incl. failures.
-- changes: generalised so a change can be 'update_rule' (no remediation target).
-- incidents: which ruleset / rule version produced the incident (optional, reported by the detector).

CREATE TABLE rule_versions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    kind TEXT NOT NULL CHECK (kind IN ('single', 'chain')),
    yaml TEXT NOT NULL CHECK (length(yaml) <= 16384),
    yaml_sha256 TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL CHECK (status IN ('draft', 'active', 'superseded')),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_by TEXT,
    activated_at TIMESTAMPTZ,
    UNIQUE (rule_id, version)
);
-- Exactly one active version per rule.
CREATE UNIQUE INDEX rule_versions_one_active ON rule_versions (rule_id) WHERE status = 'active';

CREATE FUNCTION rule_versions_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rule_versions is append-only: DELETE is not allowed'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.rule_id <> OLD.rule_id OR NEW.version <> OLD.version OR NEW.kind <> OLD.kind
       OR NEW.yaml <> OLD.yaml OR NEW.yaml_sha256 <> OLD.yaml_sha256 OR NEW.enabled <> OLD.enabled
       OR NEW.severity <> OLD.severity OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'a stored rule version is immutable; only its status can move forward'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT (
        OLD.status = NEW.status
        OR (OLD.status = 'draft' AND NEW.status IN ('active', 'superseded'))
        OR (OLD.status = 'active' AND NEW.status = 'superseded')
    ) THEN
        RAISE EXCEPTION 'invalid rule version status change: % -> %', OLD.status, NEW.status
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER rule_versions_guard_trg
    BEFORE UPDATE OR DELETE ON rule_versions
    FOR EACH ROW EXECUTE FUNCTION rule_versions_guard();

CREATE TABLE rule_backtests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_version_id BIGINT NOT NULL REFERENCES rule_versions (id),
    corpus_hash TEXT NOT NULL,
    current_hash TEXT NOT NULL,
    proposed_hash TEXT NOT NULL,
    result JSONB NOT NULL,
    ran_by TEXT NOT NULL,
    ran_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX rule_backtests_version_idx ON rule_backtests (rule_version_id, id DESC);

CREATE TABLE rule_publications (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ruleset_hash TEXT NOT NULL,
    change_id BIGINT REFERENCES changes (id),
    status TEXT NOT NULL CHECK (status IN ('published', 'failed')),
    store_version TEXT,
    error TEXT,
    actor TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX rule_publications_created_idx ON rule_publications (id DESC);

-- Generalise changes: update_rule has no remediation target and no incident/problem.
ALTER TABLE changes DROP CONSTRAINT changes_action_type_check;
ALTER TABLE changes ADD CONSTRAINT changes_action_type_check
    CHECK (action_type IN ('deactivate_access_key', 'update_rule'));
ALTER TABLE changes ALTER COLUMN target_user DROP NOT NULL;
ALTER TABLE changes ALTER COLUMN target_access_key_id DROP NOT NULL;
ALTER TABLE changes DROP CONSTRAINT changes_check;
ALTER TABLE changes ADD COLUMN rule_version_id BIGINT REFERENCES rule_versions (id);
ALTER TABLE changes ADD COLUMN backtest_id BIGINT REFERENCES rule_backtests (id);
ALTER TABLE changes ADD CONSTRAINT changes_target_check CHECK (
    (action_type = 'deactivate_access_key'
        AND target_user IS NOT NULL AND target_access_key_id IS NOT NULL
        AND rule_version_id IS NULL
        AND (incident_id IS NOT NULL OR problem_id IS NOT NULL))
    OR
    (action_type = 'update_rule'
        AND rule_version_id IS NOT NULL
        AND target_user IS NULL AND target_access_key_id IS NULL)
);
CREATE INDEX changes_rule_version_idx ON changes (rule_version_id);

ALTER TABLE incidents ADD COLUMN ruleset_hash TEXT;
ALTER TABLE incidents ADD COLUMN rule_version INTEGER;
CREATE INDEX incidents_rule_idx ON incidents (rule_id, id DESC);

GRANT SELECT, INSERT, UPDATE ON rule_versions TO trailops_app;
GRANT SELECT, INSERT ON rule_backtests, rule_publications TO trailops_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trailops_app;
