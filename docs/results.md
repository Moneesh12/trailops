# Results

Only measured numbers belong here. Nothing is estimated or invented.

## Phase 1 (local, measured 2026-11-29 on the development machine)

| Measure | Value | How measured |
| --- | --- | --- |
| Python tests | 421 passed (after Part 15, 2026-11-30; 190 at the end of Part 9) | `pytest tests` |
| Line coverage (`detector` + `app`) | 90 % (end of Part 9; not re-measured since) | `pytest tests --cov=detector --cov=app` |
| Web unit tests | 85 passed (after Part 15) | `python tasks.py test-web` |
| Playwright journeys | 2 passed (incident → change; rule change with backtest) | `python tasks.py e2e` |
| newman collection | 34 requests, 66 assertions, 0 failed (after Part 15; 18 / 36 at the end of Part 9) | `python tasks.py postman` |
| Replay twice (attack scenario) | 4 incidents (C1, C2, R2, R4); second replay added 0 | `python tasks.py demo-local` |
| Benign scenario | 0 incidents | `tests/unit`, `tests/integration/test_consumer.py` |

These are software test results on **hand-written fixtures**. They say nothing about detection quality on real CloudTrail data.

## Phase 2 (real AWS) — not measured yet

Detection rate, event-to-alert latency and duplicates after reprocessing are **not measured**. They will be recorded here after Phase 2 step A5 (Stratus Red Team).

## Live observation (single run, not a benchmark)

One manual run on 2026-11-30: a `CreateAccessKey` event timestamped 13:24:31 UTC appeared as incident #129 in the console with `created_at` 13:26:07 UTC, about 1 min 36 s later, and the alert email arrived in the same period. This is one sample with the owner watching, so it says nothing about typical latency. A5 (Stratus Red Team, several techniques, reprocessing for duplicates) has not been run.
