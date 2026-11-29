"""Attack-chain engine (implemented in Part 2). Stub: no chains configured yet."""

from __future__ import annotations

from detector.models import Event, IncidentMessage
from detector.ports import ChainStore


class ChainEngine:
    """Placeholder until Part 2."""

    def __init__(self, chains: list, store: ChainStore) -> None:
        self.chains = chains
        self.store = store

    def process(self, event: Event) -> list[IncidentMessage]:
        return []


def load_chains(path=None) -> list:
    """Load chain definitions (Part 2)."""
    return []
