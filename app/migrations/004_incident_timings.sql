-- Part 13: ITIL timings derived from the audit log (the source of truth), not stored separately.
-- acknowledged_at: first transition out of 'new'.
-- resolved_at: latest transition to 'resolved', only while the incident is resolved or closed
--              (a reopen sets it back to NULL until the incident is resolved again).

CREATE VIEW incident_timings AS
SELECT
    i.id AS incident_id,
    (
        SELECT min(a.ts) FROM audit_log a
        WHERE a.entity = 'incident:' || i.id
          AND a.action = 'incident.status_changed'
          AND a.old_value ->> 'status' = 'new'
    ) AS acknowledged_at,
    CASE WHEN i.status IN ('resolved', 'closed') THEN (
        SELECT max(a.ts) FROM audit_log a
        WHERE a.entity = 'incident:' || i.id
          AND a.action = 'incident.status_changed'
          AND a.new_value ->> 'status' = 'resolved'
    ) END AS resolved_at
FROM incidents i;

GRANT SELECT ON incident_timings TO trailops_app;
