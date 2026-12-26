"""Create the Continuwuity admin room during migration."""

from __future__ import annotations

import base64
import hashlib
import secrets
import string
import time
from typing import Any

from .context import MigrationContext
from .encoding import (
    SEP,
    b,
    compressed_state_event,
    json_bytes,
    tuple_key,
    u64,
)
from .migrate_rooms import _get_shortstatekey, _intern_state

# The admin room uses room version 10. It is stable in Continuwuity and
# matches Dendrite's historical default room version.
ADMIN_ROOM_VERSION = "10"
# ruma's Int is js_int::Int, whose maximum is the largest JavaScript safe
# integer (also the value used by Ruma for Int::MAX).
INT_MAX = 9007199254740991
ADMIN_LOCALPART = "admins"


def _b64_std_nopad(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64_url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def canonical_json(obj: Any) -> bytes:
    import json

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _redact_for_v10(event: dict[str, Any]) -> dict[str, Any]:
    """Apply room version 10 redaction rules (RedactionRules::V9)."""
    obj = {k: v for k, v in event.items() if k not in ("signatures", "unsigned")}
    allowed_top = {
        "content",
        "event_id",
        "type",
        "room_id",
        "sender",
        "state_key",
        "hashes",
        "depth",
        "prev_events",
        "auth_events",
        "origin_server_ts",
        "origin",
        "membership",
        "prev_state",
    }
    redacted = {k: v for k, v in obj.items() if k in allowed_top}
    event_type = obj.get("type")
    content = obj.get("content")
    if isinstance(content, dict):
        if event_type == "m.room.member":
            retained = {"membership", "join_authorised_via_users_server"}
        elif event_type == "m.room.create":
            retained = {"creator"}
        elif event_type == "m.room.join_rules":
            retained = {"join_rule", "allow"}
        elif event_type == "m.room.power_levels":
            retained = {
                "ban",
                "events",
                "events_default",
                "kick",
                "redact",
                "state_default",
                "users",
                "users_default",
            }
        elif event_type == "m.room.history_visibility":
            retained = {"history_visibility"}
        else:
            retained = set()
        redacted["content"] = {
            k: v for k, v in content.items() if k in retained
        }
    return redacted


def reference_hash_v10(event: dict[str, Any]) -> str:
    """Compute the room version 10 reference hash for an event."""
    candidate = {k: v for k, v in event.items() if k != "event_id"}
    redacted = _redact_for_v10(candidate)
    digest = hashlib.sha256(canonical_json(redacted)).digest()
    return _b64_url_nopad(digest)


def _content_hash(event: dict[str, Any]) -> str:
    candidate = {
        k: v
        for k, v in event.items()
        if k not in ("event_id", "hashes", "signatures", "unsigned")
    }
    digest = hashlib.sha256(canonical_json(candidate)).digest()
    return _b64_std_nopad(digest)


def _sign_event(
    event: dict[str, Any],
    server_name: str,
    key_version: str,
    private_key: Any,
) -> None:
    # Ruma signs the redacted event (matrix spec event signing rules).
    candidate = _redact_for_v10(event)
    signature = private_key.sign(canonical_json(candidate))
    event["signatures"] = {
        server_name: {f"ed25519:{key_version}": _b64_std_nopad(signature)}
    }


def _make_event(
    *,
    room_id: str,
    sender: str,
    event_type: str,
    state_key: str,
    content: dict[str, Any],
    depth: int,
    prev_events: list[str],
    auth_events: list[str],
    timestamp_ms: int,
    server_name: str,
    key_version: str,
    private_key: Any,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "auth_events": sorted(auth_events),
        "content": content,
        "depth": depth,
        "origin_server_ts": timestamp_ms,
        "prev_events": prev_events,
        "room_id": room_id,
        "sender": sender,
        "state_key": state_key,
        "type": event_type,
    }
    event["hashes"] = {"sha256": _content_hash(event)}
    _sign_event(event, server_name, key_version, private_key)
    event["event_id"] = "$" + reference_hash_v10(event)
    return event


def _random_room_localpart() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(18))


def migrate_admin_room(ctx: MigrationContext) -> None:
    """Create the admin room and its #admins:<server> alias.

    If a local #admins alias already exists (for example migrated from
    Dendrite), the existing room is kept and no new room is created.
    """
    if ADMIN_LOCALPART in ctx.local_aliases or (
        ctx.store.get("alias_roomid", b(ADMIN_LOCALPART)) is not None
    ):
        ctx.warn(
            f"local alias #{ADMIN_LOCALPART}:{ctx.server_name} already exists; "
            "admin room was not created"
        )
        ctx.detail(
            f"admin room skipped: alias #{ADMIN_LOCALPART}:{ctx.server_name} already exists"
        )
        return

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "cryptography is required to create and sign the admin room"
        ) from exc

    signing_key_id, seed = ctx.config.signing_key
    key_version = signing_key_id.split(":", 1)[1]
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    server_name = ctx.server_name
    server_user = ctx.user_id("conduit", server_name)
    room_id = f"!{_random_room_localpart()}:{server_name}"
    admin_alias = f"#{ADMIN_LOCALPART}:{server_name}"
    base_ts = int(time.time() * 1000)
    backtick = chr(96)

    create_content: dict[str, Any] = {
        "creator": server_user,
        "room_version": ADMIN_ROOM_VERSION,
        "m.federate": True,
    }
    power_levels_content: dict[str, Any] = {
        "events": {
            "m.room.canonical_alias": INT_MAX,
            "m.room.encryption": INT_MAX,
            "m.room.tombstone": INT_MAX,
        },
        "invite": 50,
        "users": {server_user: INT_MAX},
    }
    room_name = f"{server_name} Admin Room"
    room_topic = (
        f"Manage {server_name} | Run commands prefixed with "
        f"{backtick}!admin{backtick} | Run {backtick}!admin -h{backtick} for help | "
        "Documentation: https://continuwuity.org/"
    )
    topic_content: dict[str, Any] = {
        "topic": room_topic,
        "m.topic": {"m.text": [{"body": room_topic}]},
    }
    canonical_alias_content: dict[str, Any] = {"alias": admin_alias}

    specs: list[tuple[str, str, dict[str, Any]]] = [
        ("m.room.create", "", create_content),
        ("m.room.member", server_user, {"membership": "join"}),
        ("m.room.power_levels", "", power_levels_content),
        ("m.room.join_rules", "", {"join_rule": "invite"}),
        ("m.room.history_visibility", "", {"history_visibility": "shared"}),
        ("m.room.guest_access", "", {"guest_access": "forbidden"}),
        ("m.room.name", "", {"name": room_name}),
        ("m.room.topic", "", topic_content),
        ("m.room.canonical_alias", "", canonical_alias_content),
    ]

    events: list[dict[str, Any]] = []
    prev_event: str | None = None
    create_event_id: str | None = None
    member_event_id: str | None = None
    power_levels_event_id: str | None = None
    for index, (event_type, state_key, content) in enumerate(specs):
        if event_type == "m.room.create":
            auth_events: list[str] = []
        elif event_type == "m.room.member":
            auth_events = [create_event_id] if create_event_id else []
        elif event_type == "m.room.power_levels":
            auth_events = [
                event_id
                for event_id in (create_event_id, member_event_id)
                if event_id
            ]
        else:
            auth_events = [
                event_id
                for event_id in (
                    create_event_id,
                    member_event_id,
                    power_levels_event_id,
                )
                if event_id
            ]
        event = _make_event(
            room_id=room_id,
            sender=server_user,
            event_type=event_type,
            state_key=state_key,
            content=content,
            depth=index + 1,
            prev_events=[prev_event] if prev_event else [],
            auth_events=auth_events,
            timestamp_ms=base_ts + index,
            server_name=server_name,
            key_version=key_version,
            private_key=private_key,
        )
        events.append(event)
        if event_type == "m.room.create":
            create_event_id = event["event_id"]
        elif event_type == "m.room.member":
            member_event_id = event["event_id"]
        elif event_type == "m.room.power_levels":
            power_levels_event_id = event["event_id"]
        prev_event = event["event_id"]

    # Allocate short IDs and build the room state chain.
    records: list[dict[str, Any]] = []
    seid_by_event_id: dict[str, int] = {}
    for event in events:
        shorteventid = ctx.next_id()
        event_id = event["event_id"]
        seid_by_event_id[event_id] = shorteventid
        ctx.put("eventid_shorteventid", b(event_id), u64(shorteventid))
        ctx.put("shorteventid_eventid", u64(shorteventid), b(event_id))
        records.append(
            {
                "event_id": event_id,
                "type": event["type"],
                "state_key": event["state_key"],
                "obj": event,
                "shorteventid": shorteventid,
            }
        )

    def compress(records_before: list[dict[str, Any]]) -> frozenset[bytes]:
        entries: set[bytes] = set()
        for record in records_before:
            ssk = _get_shortstatekey(ctx, record["type"], record["state_key"])
            entries.add(
                compressed_state_event(
                    ssk, seid_by_event_id[record["event_id"]]
                )
            )
        return frozenset(entries)

    room_state_ctx: dict[str, Any] = {"last_id": None, "last_full": None}
    current_state: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        sid = _intern_state(
            ctx, compress(list(current_state.values())), room_state_ctx
        )
        ctx.put(
            "shorteventid_shortstatehash",
            u64(record["shorteventid"]),
            u64(sid),
        )
        current_state[(record["type"], record["state_key"])] = record
    current_sid = _intern_state(
        ctx, compress(list(current_state.values())), room_state_ctx
    )

    shortroomid = ctx.next_id()
    ctx.put("roomid_shortroomid", b(room_id), u64(shortroomid))
    ctx.put("roomid_shortstatehash", b(room_id), u64(current_sid))

    last_count = 0
    last_event_id = ""
    for record in records:
        event = record["obj"]
        event_id = record["event_id"]
        count = ctx.next_id()
        last_count = count
        last_event_id = event_id
        pdu_id = u64(shortroomid) + u64(count)
        ctx.put("pduid_pdu", pdu_id, json_bytes(event))
        ctx.put("eventid_pduid", b(event_id), pdu_id)
        ctx.put(
            "roomts_pduid",
            u64(shortroomid)
            + u64(int(event["origin_server_ts"]))
            + u64(count ^ (1 << 63)),
            b"",
        )
        for prev_event_id in event.get("prev_events") or []:
            ctx.put(
                "referencedevents",
                tuple_key(b(room_id), b(str(prev_event_id))),
                b"",
            )

    ctx.put("roomid_lasttimelinecount", b(room_id), u64(last_count))
    ctx.put("roomid_mindepth", b(room_id), u64(1))
    ctx.put(
        "roomid_pduleaves",
        tuple_key(b(room_id), b(last_event_id)),
        b"",
    )

    # Membership cache for the server user.
    ctx.put(
        "userroomid_joined",
        tuple_key(b(server_user), b(room_id)),
        b"",
    )
    ctx.put(
        "roomuserid_joined",
        tuple_key(b(room_id), b(server_user)),
        b"",
    )
    ctx.put(
        "roomuseroncejoinedids",
        tuple_key(b(server_user), b(room_id)),
        b"",
    )
    ctx.put("roomid_joinedcount", b(room_id), u64(1))
    ctx.put("roomid_invitedcount", b(room_id), u64(0))
    ctx.put("roomserverids", tuple_key(b(room_id), b(server_name)), b"")
    ctx.put("serverroomids", tuple_key(b(server_name), b(room_id)), b"")

    # Alias maps.
    ctx.put("alias_userid", b(ADMIN_LOCALPART), b(server_user))
    ctx.put("alias_roomid", b(ADMIN_LOCALPART), b(room_id))
    ctx.put(
        "aliasid_alias",
        b(room_id) + SEP + u64(ctx.next_id()),
        b(admin_alias),
    )
    ctx.local_aliases.add(ADMIN_LOCALPART)
    ctx.migrated_rooms.add(room_id)
    ctx.count("admin_room_created")
    ctx.count("rooms")
    ctx.count("room_events", len(records))
    ctx.count("room_aliases")
    ctx.detail(
        f"admin room created: room_id={room_id}, alias={admin_alias}, "
        f"events={len(records)}, owner={server_user}"
    )
