"""Migrate rooms, events, state snapshots, memberships, aliases and directory."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Iterable

from .context import MigrationContext
from .encoding import (
    SEP,
    b,
    compressed_state_event,
    json_bytes,
    parse_json_or,
    raw_json,
    state_hash,
    tuple_key,
    u64,
)

MAX_STATE_DIFF_DEPTH = 8


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _json_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _sanitize_unsigned(obj: dict[str, Any]) -> None:
    unsigned = obj.get("unsigned")
    if not isinstance(unsigned, dict):
        return
    cleaned = dict(unsigned)
    for key in (
        "age",
        "membership",
        "prev_content",
        "prev_sender",
        "redacted_because",
        "redacted_by",
        "m.relations",
    ):
        cleaned.pop(key, None)
    redacted_because = unsigned.get("redacted_because")
    if isinstance(redacted_because, dict):
        event_id = redacted_because.get("event_id")
        if isinstance(event_id, str) and event_id:
            cleaned["org.continuwuity.redacted_by"] = event_id
    if cleaned:
        obj["unsigned"] = cleaned
    else:
        obj.pop("unsigned", None)


def _prepare_event_obj(
    obj: dict[str, Any],
    room_id: str,
    event_id: str,
    room_version: str,
    depth: int,
    fallback_type: str | None,
    stats: dict[str, int],
) -> dict[str, Any]:
    obj["event_id"] = event_id
    if not isinstance(obj.get("type"), str) and fallback_type:
        obj["type"] = fallback_type
    if "room_id" not in obj:
        # Room v12 create events derive the room ID from the event ID hash and
        # must not carry a room_id field.
        if not (obj.get("type") == "m.room.create" and str(room_version) == "12"):
            obj["room_id"] = room_id
    if "content" not in obj or obj.get("content") is None:
        obj["content"] = {}
    if not isinstance(obj.get("prev_events"), list):
        obj["prev_events"] = []
    if not isinstance(obj.get("auth_events"), list):
        obj["auth_events"] = []
    if not isinstance(obj.get("depth"), int):
        obj["depth"] = int(depth)
    if not isinstance(obj.get("origin_server_ts"), int):
        try:
            obj["origin_server_ts"] = int(obj.get("origin_server_ts") or 0)
        except (TypeError, ValueError):
            obj["origin_server_ts"] = 0
    hashes = obj.get("hashes")
    if not isinstance(hashes, dict) or not isinstance(hashes.get("sha256"), str):
        obj["hashes"] = {"sha256": ""}
        stats["events_missing_hashes"] = stats.get("events_missing_hashes", 0) + 1
    if obj.get("type") == "m.room.create":
        content = obj.get("content")
        if isinstance(content, dict) and not content.get("room_version") and room_version:
            content["room_version"] = str(room_version)
    _sanitize_unsigned(obj)
    return obj


def _event_record(
    row: dict[str, Any],
    event_types: dict[int, str],
    state_key_names: dict[int, str],
    room_id: str,
    room_version: str,
    stats: dict[str, int],
) -> dict[str, Any] | None:
    event_id = row.get("event_id")
    if not event_id:
        return None
    raw_json_value = row.get("event_json")
    if raw_json_value is None:
        stats["events_missing_json"] = stats.get("events_missing_json", 0) + 1
        return None
    obj = parse_json_or(raw_json_value, None)
    if not isinstance(obj, dict):
        stats["events_invalid_json"] = stats.get("events_invalid_json", 0) + 1
        return None

    type_nid = _as_int(row.get("event_type_nid"))
    state_key_nid = _as_int(row.get("event_state_key_nid"))
    fallback_type = event_types.get(type_nid)
    depth = _as_int(row.get("depth"))
    obj = _prepare_event_obj(
        obj, room_id, str(event_id), room_version, depth, fallback_type, stats
    )

    state_key: str | None = None
    if isinstance(obj.get("state_key"), str):
        state_key = obj["state_key"]
    elif state_key_nid and state_key_nid in state_key_names:
        state_key = state_key_names[state_key_nid]
        obj["state_key"] = state_key

    return {
        "event_nid": _as_int(row.get("event_nid")),
        "event_id": str(event_id),
        "type_nid": type_nid,
        "state_key_nid": state_key_nid,
        "type": obj.get("type") or fallback_type or "",
        "state_key": state_key,
        "state_snapshot_nid": _as_int(row.get("state_snapshot_nid")),
        "depth": depth,
        "ts": _as_int(obj.get("origin_server_ts")),
        "rejected": bool(row.get("is_rejected")),
        "obj": obj,
    }


def _load_state_blocks(db: Any, block_nids: Iterable[int]) -> dict[int, list[int]]:
    ids = sorted({int(x) for x in block_nids if x})
    result: dict[int, list[int]] = {}
    if not ids or not db.has_table("roomserver_state_block"):
        return result
    for offset in range(0, len(ids), 400):
        chunk = ids[offset : offset + 400]
        sql = (
            "SELECT state_block_nid, event_nids FROM roomserver_state_block "
            f"WHERE state_block_nid IN ({','.join(str(x) for x in chunk)})"
        )
        for row in db.iter_sql(sql):
            block_nid = _as_int(row.get("state_block_nid"))
            event_nids = []
            for value in _json_list(row.get("event_nids")):
                try:
                    event_nids.append(int(value))
                except (TypeError, ValueError):
                    continue
            result[block_nid] = event_nids
    return result


def _get_shortstatekey(ctx: MigrationContext, event_type: str, state_key: str) -> int:
    pair = (event_type, state_key)
    existing = ctx.state_key_ids.get(pair)
    if existing is not None:
        return existing
    short = ctx.next_id()
    ctx.state_key_ids[pair] = short
    encoded_pair = tuple_key(b(event_type), b(state_key))
    ctx.put("statekey_shortstatekey", encoded_pair, u64(short))
    ctx.put("shortstatekey_statekey", u64(short), encoded_pair)
    return short


def _intern_state(
    ctx: MigrationContext,
    compressed: frozenset[bytes],
    room_state: dict[str, Any],
) -> int:
    digest = state_hash(sorted(compressed))
    existing = ctx.state_hash_ids.get(digest)
    if existing is not None:
        room_state["last_id"] = existing
        room_state["last_full"] = compressed
        return existing

    state_id = ctx.next_id()
    parent = room_state.get("last_id")
    last_full = room_state.get("last_full")
    if (
        parent is not None
        and last_full is not None
        and ctx.state_hash_depth.get(parent, 0) < MAX_STATE_DIFF_DEPTH
    ):
        added = sorted(compressed - last_full)
        removed = sorted(last_full - compressed)
        parent_u64 = int(parent)
        depth = ctx.state_hash_depth.get(parent, 0) + 1
    else:
        added = sorted(compressed)
        removed = []
        parent_u64 = 0
        depth = 1

    value = u64(parent_u64) + b"".join(added)
    if removed:
        value += u64(0) + b"".join(removed)
    ctx.put("shortstatehash_statediff", u64(state_id), value)
    ctx.put("statehash_shortstatehash", digest, u64(state_id))
    ctx.state_hash_ids[digest] = state_id
    ctx.state_hash_depth[state_id] = depth
    room_state["last_id"] = state_id
    room_state["last_full"] = compressed
    return state_id


def _membership_from_content(rec: dict[str, Any] | None) -> str | None:
    if not rec:
        return None
    content = rec["obj"].get("content")
    if isinstance(content, dict):
        value = content.get("membership")
        if isinstance(value, str):
            return value
    return None


def _stripped_event(rec: dict[str, Any]) -> dict[str, Any] | None:
    if rec.get("state_key") is None:
        return None
    obj = rec["obj"]
    return {
        "type": rec["type"],
        "state_key": rec["state_key"],
        "sender": obj.get("sender", ""),
        "content": obj.get("content") if isinstance(obj.get("content"), dict) else {},
    }


def _build_stripped_state(
    state_records: list[dict[str, Any]],
    sender: str | None,
    target: str,
    membership_rec: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if membership_rec:
        unsigned = membership_rec["obj"].get("unsigned")
        if isinstance(unsigned, dict):
            invite_state = unsigned.get("invite_room_state")
            if isinstance(invite_state, list) and invite_state:
                cleaned = []
                for item in invite_state:
                    if not isinstance(item, dict):
                        continue
                    if not isinstance(item.get("type"), str):
                        continue
                    cleaned.append(
                        {
                            "type": item["type"],
                            "state_key": item.get("state_key", ""),
                            "sender": item.get("sender", ""),
                            "content": item.get("content") if isinstance(item.get("content"), dict) else {},
                        }
                    )
                if cleaned:
                    return cleaned

    priority = [
        ("m.room.create", ""),
        ("m.room.join_rules", ""),
        ("m.room.canonical_alias", ""),
        ("m.room.name", ""),
        ("m.room.avatar", ""),
        ("m.room.member", sender or ""),
        ("m.room.member", target),
        ("m.room.encryption", ""),
        ("m.room.topic", ""),
    ]
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in state_records:
        if rec.get("state_key") is None:
            continue
        stripped = _stripped_event(rec)
        if stripped is not None:
            by_key[(rec["type"], rec["state_key"])] = stripped
    if membership_rec:
        stripped = _stripped_event(membership_rec)
        if stripped is not None:
            by_key[(membership_rec["type"], membership_rec["state_key"])] = stripped
    result = []
    for key in priority:
        item = by_key.get(key)
        if item is not None:
            result.append(item)
    return result


def _process_room(
    ctx: MigrationContext,
    db: Any,
    room_row: dict[str, Any],
    event_rows: list[dict[str, Any]],
    event_types: dict[int, str],
    state_key_names: dict[int, str],
    snapshot_blocks: dict[int, list[int]],
    room_memberships: list[dict[str, Any]],
    room_invites: dict[int, dict[str, Any]],
) -> None:
    room_id = str(room_row.get("room_id") or "")
    if not room_id:
        return
    room_version = str(room_row.get("room_version") or "")
    stats: dict[str, int] = {}

    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    by_nid: dict[int, dict[str, Any]] = {}
    for row in event_rows:
        rec = _event_record(row, event_types, state_key_names, room_id, room_version, stats)
        if rec is None:
            continue
        by_nid[rec["event_nid"]] = rec
        if rec["rejected"]:
            rejected.append(rec)
        else:
            accepted.append(rec)

    for name, value in stats.items():
        ctx.count(name, value)

    if not accepted and not rejected:
        return

    accepted.sort(key=lambda rec: (rec["depth"], rec["event_nid"]))

    # Allocate short event IDs for accepted events first; state compression
    # references them.
    seid_by_event_id: dict[str, int] = {}
    for rec in accepted:
        seid = ctx.next_id()
        rec["shorteventid"] = seid
        seid_by_event_id[rec["event_id"]] = seid
        ctx.put("eventid_shorteventid", b(rec["event_id"]), u64(seid))
        ctx.put("shorteventid_eventid", u64(seid), b(rec["event_id"]))

    needed_blocks: set[int] = set()
    snapshot_nids: set[int] = {int(room_row.get("state_snapshot_nid") or 0)}
    for rec in accepted:
        snapshot_nids.add(rec["state_snapshot_nid"])
    for nid in snapshot_nids:
        for block_nid in snapshot_blocks.get(nid, []):
            needed_blocks.add(block_nid)
    block_events = _load_state_blocks(db, needed_blocks)

    def resolve_snapshot(nid: int) -> list[dict[str, Any]] | None:
        if not nid or nid not in snapshot_blocks:
            return None
        merged: list[tuple[int, int, dict[str, Any]]] = []
        for block_nid in snapshot_blocks.get(nid, []):
            for event_nid in block_events.get(block_nid, []):
                rec = by_nid.get(event_nid)
                if rec is None or rec["rejected"] or rec["state_key"] is None:
                    continue
                merged.append((rec["type_nid"], rec["state_key_nid"], rec))
        merged.sort(key=lambda item: (item[0], item[1]))
        chosen: dict[tuple[int, int], dict[str, Any]] = {}
        for type_nid, state_key_nid, rec in merged:
            chosen[(type_nid, state_key_nid)] = rec
        return list(chosen.values())

    room_state_ctx: dict[str, Any] = {"last_id": None, "last_full": None}

    def compress_records(records: list[dict[str, Any]]) -> frozenset[bytes]:
        entries: set[bytes] = set()
        for rec in records:
            seid = seid_by_event_id.get(rec["event_id"])
            if seid is None:
                ctx.count("state_events_missing_shorteventid")
                continue
            if rec["state_key"] is None:
                continue
            ssk = _get_shortstatekey(ctx, rec["type"], rec["state_key"])
            entries.add(compressed_state_event(ssk, seid))
        return frozenset(entries)

    def state_id_for_records(records: list[dict[str, Any]]) -> int:
        return _intern_state(ctx, compress_records(records), room_state_ctx)

    snapshot_sid_cache: dict[int, int] = {}
    replay_state: dict[tuple[str, str], dict[str, Any]] = {}

    for rec in accepted:
        nid = rec["state_snapshot_nid"]
        sid = snapshot_sid_cache.get(nid) if nid else None
        if sid is None:
            records = resolve_snapshot(nid) if nid else None
            if records is None:
                records = list(replay_state.values())
                ctx.count("state_snapshots_rebuilt_from_replay")
            sid = state_id_for_records(records)
            if nid:
                snapshot_sid_cache[nid] = sid
        rec["state_id"] = sid
        ctx.put("shorteventid_shortstatehash", u64(rec["shorteventid"]), u64(sid))
        if rec["state_key"] is not None:
            replay_state[(rec["type"], rec["state_key"])] = rec

    current_snapshot_nid = _as_int(room_row.get("state_snapshot_nid"))
    current_state_records = resolve_snapshot(current_snapshot_nid)
    if current_state_records is None:
        current_state_records = list(replay_state.values())
        ctx.count("state_snapshots_rebuilt_from_replay")
        current_sid = state_id_for_records(current_state_records)
    else:
        cached = snapshot_sid_cache.get(current_snapshot_nid)
        if cached is not None:
            current_sid = cached
        else:
            current_sid = state_id_for_records(current_state_records)
            if current_snapshot_nid:
                snapshot_sid_cache[current_snapshot_nid] = current_sid

    if not accepted:
        # Only rejected events: persist them as outliers, but do not create a
        # room without any usable timeline.
        for rec in rejected:
            ctx.put("eventid_outlierpdu", b(rec["event_id"]), raw_json(rec["obj"]))
            ctx.put("rejectedeventids", b(rec["event_id"]), b"")
            ctx.count("rejected_events")
        return

    shortroomid = ctx.next_id()
    ctx.put("roomid_shortroomid", b(room_id), u64(shortroomid))
    ctx.put("roomid_shortstatehash", b(room_id), u64(current_sid))

    count_by_event: dict[str, int] = {}
    last_count = 0
    for rec in accepted:
        count = ctx.next_id()
        count_by_event[rec["event_id"]] = count
        last_count = count
        pdu_id = u64(shortroomid) + u64(count)
        ctx.put("pduid_pdu", pdu_id, raw_json(rec["obj"]))
        ctx.put("eventid_pduid", b(rec["event_id"]), pdu_id)
        roomts_key = (
            u64(shortroomid)
            + u64(rec["ts"])
            + u64(count ^ (1 << 63))
        )
        ctx.put("roomts_pduid", roomts_key, b"")
        ctx.count("room_events")

    ctx.put("roomid_lasttimelinecount", b(room_id), u64(last_count))
    min_depth = min(rec["depth"] for rec in accepted)
    ctx.put("roomid_mindepth", b(room_id), u64(min_depth))

    for rec in rejected:
        ctx.put("eventid_outlierpdu", b(rec["event_id"]), raw_json(rec["obj"]))
        ctx.put("rejectedeventids", b(rec["event_id"]), b"")
        ctx.count("rejected_events")

    known_ids = {rec["event_id"] for rec in accepted} | {
        rec["event_id"] for rec in rejected
    }
    referenced: set[str] = set()
    for rec in accepted:
        for prev in rec["obj"].get("prev_events") or []:
            if not isinstance(prev, str):
                continue
            if prev in known_ids:
                referenced.add(prev)
                ctx.put(
                    "referencedevents", tuple_key(b(room_id), b(prev)), b""
                )

    latest_ids: list[str] = []
    for nid_value in _json_list(room_row.get("latest_event_nids")):
        rec = by_nid.get(_as_int(nid_value))
        if rec is not None and not rec["rejected"]:
            latest_ids.append(rec["event_id"])
    if latest_ids:
        extremities = list(dict.fromkeys(latest_ids))
    else:
        extremities = [
            rec["event_id"] for rec in accepted if rec["event_id"] not in referenced
        ]
    for event_id in extremities:
        ctx.put("roomid_pduleaves", tuple_key(b(room_id), b(event_id)), b"")

    # Relations (m.relates_to) index and thread participant cache.
    accepted_by_id = {rec["event_id"]: rec for rec in accepted}
    thread_participants: dict[str, set[str]] = {}
    for rec in accepted:
        content = rec["obj"].get("content")
        if not isinstance(content, dict):
            continue
        relates = content.get("m.relates_to")
        if not isinstance(relates, dict):
            continue
        target = relates.get("event_id")
        rel_type = relates.get("rel_type")
        if not (isinstance(target, str) and isinstance(rel_type, str) and rel_type):
            continue
        target_count = count_by_event.get(target)
        if target_count is None:
            continue
        from_count = count_by_event[rec["event_id"]]
        ctx.put("tofrom_relation", u64(target_count) + u64(from_count), b(rel_type))
        ctx.count("relations_indexed")
        if rel_type == "m.thread":
            users = thread_participants.setdefault(target, set())
            root_rec = accepted_by_id.get(target)
            if root_rec is not None:
                root_sender = root_rec["obj"].get("sender")
                if isinstance(root_sender, str):
                    users.add(root_sender)
            sender = rec["obj"].get("sender")
            if isinstance(sender, str):
                users.add(sender)

    for root_id, users in sorted(thread_participants.items()):
        root_count = count_by_event.get(root_id)
        if root_count is None or not users:
            continue
        root_pdu_id = u64(shortroomid) + u64(root_count)
        ctx.put(
            "threadid_userids",
            root_pdu_id,
            SEP.join(b(user_id) for user_id in sorted(users)),
        )
        ctx.count("thread_participants")

    # Membership and room state cache.
    table_memberships: dict[str, dict[str, Any]] = {}
    for row in room_memberships:
        target_nid = _as_int(row.get("target_nid"))
        user_id = state_key_names.get(target_nid)
        if not user_id or not user_id.startswith("@"):
            continue
        table_memberships[user_id] = row

    state_members: dict[str, dict[str, Any]] = {}
    for rec in current_state_records:
        if rec["type"] == "m.room.member" and rec["state_key"]:
            state_members[rec["state_key"]] = rec

    invites_by_user: dict[str, dict[str, Any]] = {}
    for target_nid, invite_row in room_invites.items():
        invited_user = state_key_names.get(target_nid)
        if invited_user and invited_user.startswith("@"):
            invites_by_user[invited_user] = invite_row

    considered_users = set(state_members) | set(table_memberships)
    joined_count = 0
    invited_count = 0
    joined_servers: set[str] = set()
    local_joined_users: set[str] = set()

    for user_id in sorted(considered_users):
        table_row = table_memberships.get(user_id, {})
        rec = state_members.get(user_id)
        if rec is None and table_row:
            event_nid = _as_int(table_row.get("event_nid"))
            candidate = by_nid.get(event_nid)
            if candidate is not None and not candidate["rejected"]:
                rec = candidate
        if rec is None and user_id in invites_by_user:
            invite_obj = parse_json_or(invites_by_user[user_id].get("invite_event_json"), None)
            if isinstance(invite_obj, dict):
                rec = {
                    "event_nid": 0,
                    "event_id": str(invite_obj.get("event_id") or ""),
                    "type_nid": 0,
                    "state_key_nid": 0,
                    "type": "m.room.member",
                    "state_key": user_id,
                    "state_snapshot_nid": 0,
                    "depth": 0,
                    "ts": _as_int(invite_obj.get("origin_server_ts")),
                    "rejected": False,
                    "obj": invite_obj,
                }
        membership = _membership_from_content(rec)
        if membership is None and table_row:
            membership = {3: "join", 2: "invite", 4: "knock", 1: "leave"}.get(
                _as_int(table_row.get("membership_nid"))
            )
        if membership is None:
            continue
        forgotten = bool(table_row.get("forgotten") or False)
        sender = None
        if rec is not None and isinstance(rec["obj"].get("sender"), str):
            sender = rec["obj"]["sender"]
        if not sender and table_row:
            sender_nid = _as_int(table_row.get("sender_nid"))
            sender = state_key_names.get(sender_nid)

        user_server = user_id.split(":", 1)[1] if ":" in user_id else ""
        if user_server and user_server != ctx.server_name:
            ctx.put("remoteuserid_remoteuser", b(user_id), b"")

        if membership == "join":
            joined_count += 1
            ctx.put("userroomid_joined", tuple_key(b(user_id), b(room_id)), b"")
            ctx.put("roomuserid_joined", tuple_key(b(room_id), b(user_id)), b"")
            if user_server:
                joined_servers.add(user_server)
            if user_server == ctx.server_name:
                local_joined_users.add(user_id)
        elif membership == "invite":
            invited_count += 1
            stripped = _build_stripped_state(current_state_records, sender, user_id, rec)
            ctx.put(
                "userroomid_invitestate",
                tuple_key(b(user_id), b(room_id)),
                json_bytes(stripped),
            )
            ctx.put(
                "roomuserid_invitecount",
                tuple_key(b(room_id), b(user_id)),
                u64(ctx.next_id()),
            )
            if sender:
                ctx.put(
                    "userroomid_invitesender",
                    tuple_key(b(user_id), b(room_id)),
                    b(sender),
                )
            ctx.count("invited_members")
        elif membership in ("leave", "ban"):
            if forgotten:
                continue
            left_obj = rec["obj"] if rec is not None else None
            ctx.put(
                "userroomid_leftstate",
                tuple_key(b(user_id), b(room_id)),
                raw_json(left_obj) if left_obj is not None else b"null",
            )
            ctx.put(
                "roomuserid_leftcount",
                tuple_key(b(room_id), b(user_id)),
                u64(ctx.next_id()),
            )
            ctx.count("left_members")
        elif membership == "knock":
            knocked = _build_stripped_state(current_state_records, sender, user_id, rec)
            ctx.put(
                "userroomid_knockedstate",
                tuple_key(b(user_id), b(room_id)),
                json_bytes(knocked),
            )
            ctx.put(
                "roomuserid_knockedcount",
                tuple_key(b(room_id), b(user_id)),
                u64(ctx.next_id()),
            )
            ctx.count("knocked_members")

    ctx.put("roomid_joinedcount", b(room_id), u64(joined_count))
    ctx.put("roomid_invitedcount", b(room_id), u64(invited_count))
    for server in sorted(joined_servers):
        ctx.put("roomserverids", tuple_key(b(room_id), b(server)), b"")
        ctx.put("serverroomids", tuple_key(b(server), b(room_id)), b"")

    # Users who have ever joined, from room history.
    ever_joined: set[str] = set()
    for rec in accepted:
        if rec["type"] != "m.room.member" or not rec["state_key"]:
            continue
        if _membership_from_content(rec) == "join":
            ever_joined.add(rec["state_key"])
    for user_id in sorted(ever_joined):
        ctx.put("roomuseroncejoinedids", tuple_key(b(user_id), b(room_id)), b"")

    encrypted = any(
        rec["type"] == "m.room.encryption" for rec in current_state_records
    )
    if encrypted:
        for user_id in sorted(local_joined_users):
            if user_id not in ctx.users_with_keys:
                continue
            count = ctx.next_id()
            ctx.put(
                "keychangeid_userid",
                tuple_key(b(room_id), u64(count)),
                b(user_id),
            )
            ctx.count("key_change_room_entries")

    ctx.migrated_rooms.add(room_id)
    ctx.count("rooms")
    ctx.detail(
        f"room {room_id}: events={len(accepted)} (+{len(rejected)} rejected), "
        f"state_entries={len(current_state_records)}, "
        f"joined={joined_count}, invited={invited_count}, "
        f"extremities={len(extremities)}, encrypted={encrypted}"
    )


def _parse_alias(alias: str, server_name: str) -> tuple[str, str] | None:
    if not alias.startswith("#"):
        return None
    body = alias[1:]
    if ":" in body:
        localpart, server = body.rsplit(":", 1)
        if server != server_name:
            return None
        return localpart, alias
    return body, f"#{body}:{server_name}"


def _migrate_aliases(ctx: MigrationContext, db: Any) -> None:
    if not db.has_table("roomserver_room_aliases"):
        return
    server_user = ctx.user_id("conduit", ctx.server_name)
    processed = 0
    for row in db.iter_rows("roomserver_room_aliases"):
        processed += 1
        ctx.progress("alias rows", processed, every=500)
        alias = row.get("alias")
        room_id = row.get("room_id")
        creator = row.get("creator_id")
        if not alias or not room_id:
            continue
        parsed = _parse_alias(str(alias), ctx.server_name)
        if parsed is None:
            ctx.count("skipped_remote_aliases")
            continue
        localpart, full_alias = parsed
        if str(room_id) not in ctx.migrated_rooms:
            ctx.count("aliases_skipped_missing_room")
            continue
        ctx.put("alias_userid", b(localpart), b(str(creator or server_user)))
        ctx.put("alias_roomid", b(localpart), b(str(room_id)))
        ctx.local_aliases.add(localpart)
        count = ctx.next_id()
        alias_id = b(str(room_id)) + SEP + u64(count)
        ctx.put("aliasid_alias", alias_id, b(full_alias))
        ctx.count("room_aliases")
    ctx.detail(
        f"aliases: rows={processed}, migrated={ctx.stats.get('room_aliases', 0)}"
    )


def _migrate_public_rooms(ctx: MigrationContext, db: Any) -> None:
    if not db.has_table("roomserver_published"):
        return
    processed = 0
    for row in db.iter_rows("roomserver_published"):
        processed += 1
        if row.get("published"):
            room_id = row.get("room_id")
            if room_id and str(room_id) in ctx.migrated_rooms:
                ctx.put("publicroomids", b(str(room_id)), b"")
                ctx.count("public_rooms")
    ctx.detail(
        f"published rooms: rows={processed}, public={ctx.stats.get('public_rooms', 0)}"
    )


def migrate_rooms(ctx: MigrationContext) -> None:
    db = ctx.source.db("roomserver")
    if not db.has_table("roomserver_rooms"):
        ctx.warn("roomserver_rooms table not found; no rooms migrated")
        return

    event_types: dict[int, str] = {}
    if db.has_table("roomserver_event_types"):
        for row in db.iter_rows("roomserver_event_types"):
            event_types[_as_int(row.get("event_type_nid"))] = str(row.get("event_type") or "")
    state_key_names: dict[int, str] = {}
    if db.has_table("roomserver_event_state_keys"):
        for row in db.iter_rows("roomserver_event_state_keys"):
            state_key_names[_as_int(row.get("event_state_key_nid"))] = str(
                row.get("event_state_key") or ""
            )

    rooms_by_nid: dict[int, dict[str, Any]] = {}
    for row in db.iter_rows("roomserver_rooms"):
        rooms_by_nid[_as_int(row.get("room_nid"))] = row

    snapshot_blocks: dict[int, list[int]] = {}
    if db.has_table("roomserver_state_snapshots"):
        for row in db.iter_rows("roomserver_state_snapshots"):
            blocks = []
            for value in _json_list(row.get("state_block_nids")):
                try:
                    blocks.append(int(value))
                except (TypeError, ValueError):
                    continue
            snapshot_blocks[_as_int(row.get("state_snapshot_nid"))] = blocks

    memberships_by_room: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if db.has_table("roomserver_membership"):
        for row in db.iter_rows("roomserver_membership"):
            memberships_by_room[_as_int(row.get("room_nid"))].append(row)

    invites_by_room: dict[int, dict[int, dict[str, Any]]] = defaultdict(dict)
    if db.has_table("roomserver_invites"):
        for row in db.iter_rows("roomserver_invites"):
            if row.get("retired"):
                continue
            invites_by_room[_as_int(row.get("room_nid"))][
                _as_int(row.get("target_nid"))
            ] = row

    if not db.has_table("roomserver_events"):
        ctx.warn("roomserver_events table not found; no room events migrated")
        _migrate_aliases(ctx, db)
        _migrate_public_rooms(ctx, db)
        return

    ctx.detail(
        f"roomserver preload: rooms={len(rooms_by_nid)}, "
        f"state_snapshots={len(snapshot_blocks)}, "
        f"membership_rows={sum(len(rows) for rows in memberships_by_room.values())}, "
        f"invite_rows={sum(len(rows) for rows in invites_by_room.values())}"
    )
    has_json = db.has_table("roomserver_event_json")
    event_json_expr = "j.event_json AS event_json" if has_json else "NULL AS event_json"
    join_clause = (
        "LEFT JOIN roomserver_event_json j ON j.event_nid = e.event_nid" if has_json else ""
    )
    sql = (
        "SELECT e.room_nid, e.event_nid, e.event_type_nid, e.event_state_key_nid, "
        "e.sent_to_output, e.state_snapshot_nid, e.depth, e.event_id, "
        f"e.auth_event_nids, e.is_rejected, {event_json_expr} "
        "FROM roomserver_events e "
        f"{join_clause} "
        "ORDER BY e.room_nid, e.event_nid"
    )

    current_room_nid: int | None = None
    current_rows: list[dict[str, Any]] = []
    for row in db.iter_sql(sql):
        room_nid = _as_int(row.get("room_nid"))
        if current_room_nid is None:
            current_room_nid = room_nid
        if room_nid != current_room_nid:
            room_row = rooms_by_nid.get(current_room_nid)
            if room_row is not None:
                _process_room(
                    ctx,
                    db,
                    room_row,
                    current_rows,
                    event_types,
                    state_key_names,
                    snapshot_blocks,
                    memberships_by_room.get(current_room_nid, []),
                    invites_by_room.get(current_room_nid, {}),
                )
            ctx.progress(
                "rooms processed",
                ctx.stats.get("rooms", 0),
                every=100,
            )
            current_room_nid = room_nid
            current_rows = []
        current_rows.append(row)

    if current_room_nid is not None and current_rows:
        room_row = rooms_by_nid.get(current_room_nid)
        if room_row is not None:
            _process_room(
                ctx,
                db,
                room_row,
                current_rows,
                event_types,
                state_key_names,
                snapshot_blocks,
                memberships_by_room.get(current_room_nid, []),
                invites_by_room.get(current_room_nid, {}),
            )
            ctx.progress(
                "rooms processed",
                ctx.stats.get("rooms", 0),
                every=100,
            )

    _migrate_aliases(ctx, db)
    _migrate_public_rooms(ctx, db)
