"""Shared state for a migration run."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import DendriteConfig
from .counter import Counter
from .db import DendriteSource
from .store import MapStore


@dataclass
class MigrationContext:
    config: DendriteConfig
    source: DendriteSource
    store: MapStore
    counter: Counter
    database_path: Path
    dry_run: bool = False
    admins: set[str] = field(default_factory=set)
    local_users: set[str] = field(default_factory=set)
    users_with_keys: set[str] = field(default_factory=set)
    state_key_ids: dict[tuple[str, str], int] = field(default_factory=dict)
    state_hash_ids: dict[bytes, int] = field(default_factory=dict)
    state_hash_depth: dict[int, int] = field(default_factory=dict)
    migrated_rooms: set[str] = field(default_factory=set)
    local_aliases: set[str] = field(default_factory=set)
    account_rows: dict[str, dict[str, Any]] = field(default_factory=dict)
    device_sessions: dict[tuple[str, str, int], str] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    report: dict[str, Any] = field(default_factory=dict)

    @property
    def server_name(self) -> str:
        return self.config.server_name

    def put(self, cf: str, key: bytes, value: bytes = b"") -> None:
        self.store.put(cf, key, value)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def count(self, name: str, quantity: int = 1) -> None:
        self.stats[name] = self.stats.get(name, 0) + quantity

    def next_id(self) -> int:
        return self.counter.next()

    def user_id(self, localpart: str, server_name: str) -> str:
        return f"@{localpart}:{server_name}"
