"""Verification of the generated continuwuity database."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from .config import ed25519_pkcs8_der_v1
from .context import MigrationContext
from .encoding import SEP, state_hash, u64
from .migrate_global import DATABASE_VERSION, MIGRATION_MARKERS
from .push_rules import (
    PUSH_RULES_EVENT_TYPE,
    account_data_event_type,
    account_data_user_id,
    validate_push_rules_content,
)
from .store import JsonlStore, MapStore


def _int_key(value: bytes) -> int:
    return int.from_bytes(value, "big")


def _iter_items(store: MapStore, cf: str):
    return store.iter_items(cf)


def _decode_state_diff(value: bytes) -> tuple[int, list[bytes], list[bytes]]:
    if len(value) < 8:
        raise ValueError("state diff shorter than parent field")
    parent = int.from_bytes(value[:8], "big")
    added: list[bytes] = []
    removed: list[bytes] = []
    add_mode = True
    index = 8
    while index + 16 <= len(value):
        chunk = value[index : index + 16]
        if add_mode and chunk[:8] == b"\x00" * 8:
            add_mode = False
            index += 8
            continue
        (added if add_mode else removed).append(chunk)
        index += 16
    if index != len(value):
        raise ValueError(f"state diff has {len(value) - index} trailing bytes")
    return parent, added, removed


def verify_migration(
    ctx: MigrationContext,
    store: MapStore,
    full: bool = False,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        ctx.detail(f"verify {name}: {'OK' if ok else 'FAIL'}{' - ' + detail if detail else ''}")
        if not ok:
            issues.append(f"{name}: {detail}")
        return bool(ok)

    counts = store.counts()

    version_raw = store.get("global", b"version")
    version = _int_key(version_raw) if version_raw and len(version_raw) == 8 else None
    check(
        "database_version",
        version == DATABASE_VERSION,
        f"expected {DATABASE_VERSION}, got {version}",
    )

    counter_raw = store.get("global", b"c")
    counter = _int_key(counter_raw) if counter_raw and len(counter_raw) == 8 else None
    check(
        "global_counter",
        counter == ctx.counter.value,
        f"stored={counter}, allocated={ctx.counter.value}",
    )

    keypair = store.get("global", b"keypair")
    expected_key_id, expected_seed = ctx.config.signing_key
    expected_version = expected_key_id.split(":", 1)[1].encode("utf-8")
    expected_keypair = expected_version + SEP + ed25519_pkcs8_der_v1(expected_seed)
    check(
        "signing_keypair",
        keypair == expected_keypair,
        f"keypair entry matches {expected_key_id}",
    )

    missing_markers = [
        marker
        for marker in MIGRATION_MARKERS
        if store.get("global", marker.encode("utf-8")) is None
    ]
    check(
        "migration_markers",
        not missing_markers,
        f"missing: {', '.join(missing_markers)}" if missing_markers else "all present",
    )

    expected_counts = {
        "userid_password": None,
        "pduid_pdu": ctx.stats.get("room_events", 0),
        "eventid_pduid": ctx.stats.get("room_events", 0),
        "eventid_shorteventid": ctx.stats.get("room_events", 0),
        "shorteventid_eventid": ctx.stats.get("room_events", 0),
        "roomid_shortroomid": ctx.stats.get("rooms", 0),
        "roomid_shortstatehash": ctx.stats.get("rooms", 0),
        "mediaid_file": ctx.stats.get("media_files", 0),
        "readreceiptid_readreceipt": ctx.stats.get("read_receipts", 0),
        "keyid_key": ctx.stats.get("device_keys", 0)
        + ctx.stats.get("cross_signing_keys", 0),
        "alias_roomid": ctx.stats.get("room_aliases", 0),
        "registrationtoken_info": ctx.stats.get("registration_tokens", 0),
        "todeviceid_events": ctx.stats.get("to_device_events", 0),
    }
    if "accounts" in ctx.stats:
        expected_counts["userid_password"] = len(ctx.local_users)

    for cf, expected in expected_counts.items():
        if expected is None:
            continue
        actual = counts.get(cf, 0)
        check(
            f"count:{cf}",
            actual == expected,
            f"expected {expected}, got {actual}",
        )

    # Deep checks require iterating the maps; JsonlStore cannot be re-read.
    if isinstance(store, JsonlStore):
        return {
            "ok": not issues,
            "checks": checks,
            "issues": issues,
            "map_counts": counts,
        }

    admin_room_raw = store.get("alias_roomid", b"admins")
    if ctx.stats.get("admin_room_created"):
        admin_room = admin_room_raw.decode("utf-8", errors="replace") if admin_room_raw else ""
        conduit_user = f"@conduit:{ctx.server_name}".encode("utf-8")
        admin_ok = (
            bool(admin_room)
            and store.get("roomid_shortroomid", admin_room.encode("utf-8")) is not None
            and store.get("roomid_shortstatehash", admin_room.encode("utf-8")) is not None
            and store.get(
                "userroomid_joined",
                conduit_user + SEP + admin_room.encode("utf-8"),
            )
            is not None
        )
        check(
            "admin_room",
            admin_ok,
            f"admin room {admin_room!r}, alias #admins:{ctx.server_name}",
        )

    push_rules_checked = 0
    push_rules_bad = 0
    for key, raw in _iter_items(store, "roomuserdataid_accountdata"):
        if account_data_event_type(key) != PUSH_RULES_EVENT_TYPE.encode("utf-8"):
            continue
        push_rules_checked += 1
        ctx.progress("push_rules events verified", push_rules_checked, every=1000)
        user_id = account_data_user_id(key)
        try:
            event = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            push_rules_bad += 1
            issues.append(f"m.push_rules for {user_id} is invalid JSON: {exc}")
            continue
        if not isinstance(event, dict) or event.get("type") != PUSH_RULES_EVENT_TYPE:
            push_rules_bad += 1
            issues.append(f"m.push_rules for {user_id} has an invalid event wrapper")
            continue
        errors = validate_push_rules_content(event.get("content"))
        if errors:
            push_rules_bad += 1
            issues.append(
                f"m.push_rules for {user_id} is incompatible: " + "; ".join(errors)
            )
    check(
        "push_rules_compatibility",
        push_rules_bad == 0,
        f"{push_rules_checked} events checked, {push_rules_bad} invalid",
    )

    diffs: dict[int, tuple[int, list[bytes], list[bytes]]] = {}
    for key, value in _iter_items(store, "shortstatehash_statediff"):
        if len(key) != 8:
            issues.append(f"state diff key has invalid length {len(key)}")
            continue
        try:
            diffs[_int_key(key)] = _decode_state_diff(value)
        except ValueError as exc:
            issues.append(f"state diff {key.hex()} invalid: {exc}")

    full_state_cache: dict[int, frozenset[bytes]] = {}

    def resolve_state(sid: int, stack: tuple[int, ...] = ()) -> frozenset[bytes]:
        if sid in full_state_cache:
            return full_state_cache[sid]
        if sid in stack:
            raise ValueError(f"state diff cycle at {sid}: {stack + (sid,)}")
        if sid not in diffs:
            raise ValueError(f"missing state diff for {sid}")
        parent, added, removed = diffs[sid]
        base = set(resolve_state(parent, stack + (sid,))) if parent else set()
        base.update(added)
        base.difference_update(removed)
        state = frozenset(base)
        full_state_cache[sid] = state
        return state

    state_entries = list(_iter_items(store, "statehash_shortstatehash"))
    bad_hashes = 0
    state_checked = 0
    for digest, sid_raw in state_entries:
        state_checked += 1
        ctx.progress("state hashes verified", state_checked, every=10000)
        if len(digest) != 32 or len(sid_raw) != 8:
            bad_hashes += 1
            continue
        sid = _int_key(sid_raw)
        try:
            resolved = resolve_state(sid)
            computed = state_hash(sorted(resolved))
        except ValueError as exc:
            issues.append(f"state chain error: {exc}")
            bad_hashes += 1
            continue
        if computed != digest:
            bad_hashes += 1
            issues.append(f"state hash mismatch for shortstatehash {sid}")
    check(
        "state_hashes",
        bad_hashes == 0,
        f"{len(state_entries)} state hashes verified, {bad_hashes} bad",
    )

    short_to_event = {
        _int_key(key): value for key, value in _iter_items(store, "shorteventid_eventid")
    }
    bad_event_states = 0
    for key, value in _iter_items(store, "shorteventid_shortstatehash"):
        if len(key) != 8 or len(value) != 8:
            bad_event_states += 1
            continue
        shorteventid = _int_key(key)
        state_id = _int_key(value)
        if shorteventid not in short_to_event or state_id not in diffs:
            bad_event_states += 1
    check(
        "event_state_references",
        bad_event_states == 0,
        f"{bad_event_states} invalid shorteventid->state references",
    )

    bad_room_states = 0
    for _key, value in _iter_items(store, "roomid_shortstatehash"):
        if len(value) != 8 or _int_key(value) not in diffs:
            bad_room_states += 1
    check(
        "room_state_references",
        bad_room_states == 0,
        f"{bad_room_states} rooms point at missing state snapshots",
    )

    # PDU checks: all when full=True, otherwise a sample of up to 500.
    pdu_checks = 0
    bad_pdus = 0
    seen_pdus = 0
    for event_id, pdu_id in _iter_items(store, "eventid_pduid"):
        if not full and seen_pdus >= 500:
            break
        seen_pdus += 1
        ctx.progress("PDUs checked", seen_pdus, every=10000)
        pdu_checks += 1
        if len(pdu_id) != 16:
            bad_pdus += 1
            continue
        raw = store.get("pduid_pdu", pdu_id)
        if raw is None:
            bad_pdus += 1
            continue
        try:
            obj = json.loads(raw)
        except ValueError:
            bad_pdus += 1
            continue
        required = [
            "event_id",
            "sender",
            "origin_server_ts",
            "type",
            "content",
            "prev_events",
            "depth",
            "auth_events",
            "hashes",
        ]
        if any(key not in obj for key in required):
            bad_pdus += 1
            continue
        if obj.get("event_id") != event_id.decode("utf-8", errors="replace"):
            bad_pdus += 1
            continue
        if obj.get("type") != "m.room.create" and "room_id" not in obj:
            bad_pdus += 1
    check(
        "pdu_structure",
        bad_pdus == 0,
        f"checked {pdu_checks} events, {bad_pdus} invalid",
    )

    # Media metadata key shape and files.
    bad_media = 0
    media_dir = ctx.database_path / "media"
    media_checked = 0
    for key, _value in _iter_items(store, "mediaid_file"):
        media_checked += 1
        ctx.progress("media metadata verified", media_checked, every=1000)
        parts = key.split(SEP)
        if len(parts) != 4 or len(parts[1]) != 8:
            bad_media += 1
            continue
        if not ctx.dry_run:
            import base64
            import hashlib

            name = base64.urlsafe_b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")
            if not (media_dir / name).is_file():
                bad_media += 1
    check(
        "media_files",
        bad_media == 0,
        f"{counts.get('mediaid_file', 0)} metadata entries, {bad_media} invalid",
    )

    return {
        "ok": not issues,
        "checks": checks,
        "issues": issues,
        "map_counts": counts,
    }
