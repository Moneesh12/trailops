-- Part 12: suggested changes derived by the detector (optional message field, schema_version 1).
-- A suggestion is only a prefill for the analyst; changes still go through propose -> four-eyes approval.

ALTER TABLE incidents
    ADD COLUMN suggested_changes JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX changes_incident_idx ON changes (incident_id);
