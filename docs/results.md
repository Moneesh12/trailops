# Results

Only measured numbers belong here. Nothing is estimated or invented.

## Phase 1 (local, measured 2026-11-29 on the development machine)

| Measure | Value | How measured |
| --- | --- | --- |
| Python tests | 274 passed (after Part 13, 2026-11-30; 190 at the end of Part 9) | `pytest tests` |
| Line coverage (`detector` + `app`) | 90 % (end of Part 9; not re-measured since) | `pytest tests --cov=detector --cov=app` |
| Web unit tests | 53 passed (after Part 13) | `python tasks.py test-web` |
| Playwright journey | 1 passed | `python tasks.py e2e` |
| newman collection | 18 requests, 36 assertions, 0 failed | `python tasks.py postman` |
| Replay twice (attack scenario) | 4 incidents (C1, C2, R2, R4); second replay added 0 | `python tasks.py demo-local` |
| Benign scenario | 0 incidents | `tests/unit`, `tests/integration/test_consumer.py` |

These are software test results on **hand-written fixtures**. They say nothing about detection quality on real CloudTrail data.

## Phase 2 (real AWS) — not measured yet

Detection rate, event-to-alert latency and duplicates after reprocessing are **not measured**. They will be recorded here after Phase 2 step A5 (Stratus Red Team).
