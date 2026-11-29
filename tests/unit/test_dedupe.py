from __future__ import annotations

import threading

from detector.adapters.local import MemoryDedupeStore
from tests.unit.helpers import make_detector, make_event


def test_first_time_false_then_true():
    store = MemoryDedupeStore()
    assert store.seen_before("a") is False
    assert store.seen_before("a") is True
    assert store.seen_before("b") is False


def test_atomic_under_concurrency():
    store = MemoryDedupeStore()
    results: list[bool] = []

    def worker() -> None:
        results.append(store.seen_before("same"))

    threads = [threading.Thread(target=worker) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(False) == 1


def test_detector_ignores_duplicate_event_ids():
    det = make_detector()
    ev = make_event("CreateAccessKey", eid="same-id")
    assert len(det.process_event(ev)) == 1
    assert det.process_event(ev) == []
    assert det.stats.duplicates == 1
