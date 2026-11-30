-- Part 16: tamper-evident audit log (hash chain).
-- Each entry stores the previous entry's hash (prev_hash; 64 zeros for the first entry) and
-- entry_hash = SHA-256(canonical JSON of the entry, including prev_hash). See app/audit_chain.py.
--
-- The columns start nullable. After this file runs, the migration runner calls
-- app.db.chain_migration.backfill_audit_chain in the SAME transaction: it hashes the existing rows in seq
-- order (Python, so the hashing is identical to append_audit), then makes both columns NOT NULL, unique and
-- lowercase hex. UNIQUE (prev_hash) means the database itself refuses two entries linking to one parent.
ALTER TABLE audit_log
    ADD COLUMN prev_hash CHAR(64),
    ADD COLUMN entry_hash CHAR(64);

COMMENT ON COLUMN audit_log.prev_hash IS 'entry_hash of entry seq-1; 64 zeros for seq 1 (genesis)';
COMMENT ON COLUMN audit_log.entry_hash IS 'SHA-256 of the canonical JSON of this entry including prev_hash';
