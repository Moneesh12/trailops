-- Part 10: explainable detections. Optional fields from the detector message (schema_version 1, additive).
-- NULL for incidents created before this migration or by a detector that did not send them.

ALTER TABLE incident_events
    ADD COLUMN arrival_rank INTEGER CHECK (arrival_rank IS NULL OR arrival_rank >= 1);

ALTER TABLE incidents
    ADD COLUMN completed_by_event_id TEXT;
