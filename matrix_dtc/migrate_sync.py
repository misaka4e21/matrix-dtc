"""Migrate read receipts, notification counts and to-device messages."""

from __future__ import annotations

import json

from .context import MigrationContext
from .encoding import b, json_bytes, parse_json_or, tuple_key, u64


def _event_pdu_count(ctx: MigrationContext, event_id: str) -> int | None:
    raw = ctx.store.get("eventid_pduid", b(event_id))
    if raw is None or len(raw) < 16:
        return None
    return int.from_bytes(raw[8:16], "big")


def _room_last_count(ctx: MigrationContext, room_id: str) -> int:
    raw = ctx.store.get("roomid_lasttimelinecount", b(room_id))
    if raw is None or len(raw) < 8:
        return 0
    return int.from_bytes(raw[:8], "big")


def migrate_receipts(ctx: MigrationContext) -> None:
    db = ctx.source.try_db("syncapi")
    if db is None or not db.has_table("syncapi_receipts"):
        return
    private_reads: dict[tuple[str, str], int] = {}
    processed = 0
    for row in db.iter_rows("syncapi_receipts", "id"):
        processed += 1
        ctx.progress("receipt rows", processed, every=1000)
        room_id = row.get("room_id")
        receipt_type = row.get("receipt_type")
        user_id = row.get("user_id")
        event_id = row.get("event_id")
        receipt_ts = row.get("receipt_ts")
        if not (room_id and receipt_type and user_id and event_id):
            continue
        pdu_count = _event_pdu_count(ctx, str(event_id))
        private_key = tuple_key(b(str(room_id)), b(str(user_id)))
        if str(receipt_type) == "m.read.private":
            if pdu_count is None:
                ctx.count("private_receipts_skipped_missing_event")
                continue
            private_reads[private_key] = max(private_reads.get(private_key, 0), pdu_count)
            continue
        if str(receipt_type) != "m.read":
            ctx.count("receipts_skipped_unsupported_type")
            continue
        try:
            ts = int(receipt_ts or 0)
        except (TypeError, ValueError):
            ts = 0
        receipt = {
            "type": "m.receipt",
            "room_id": str(room_id),
            "content": {
                str(event_id): {
                    "m.read": {
                        str(user_id): {"ts": ts}
                    }
                }
            },
        }
        count = ctx.next_id()
        ctx.put(
            "readreceiptid_readreceipt",
            tuple_key(b(str(room_id)), u64(count), b(str(user_id))),
            json_bytes(receipt),
        )

        ctx.count("read_receipts")

    for private_key, pdu_count in private_reads.items():
        ctx.put("roomuserid_privateread", private_key, u64(pdu_count))
        ctx.put(
            "roomuserid_lastprivatereadupdate",
            private_key,
            u64(ctx.next_id()),
        )
    ctx.detail(
        f"receipts: rows={processed}, public={ctx.stats.get('read_receipts', 0)}, "
        f"private={len(private_reads)}"
    )


def migrate_notification_counts(ctx: MigrationContext) -> None:
    db = ctx.source.try_db("syncapi")
    if db is None or not db.has_table("syncapi_notification_data"):
        return
    processed = 0
    for row in db.iter_rows("syncapi_notification_data"):
        processed += 1
        ctx.progress("notification count rows", processed, every=1000)
        user_id = row.get("user_id")
        room_id = row.get("room_id")
        if not user_id or not room_id:
            continue
        key = tuple_key(b(str(user_id)), b(str(room_id)))
        notification_count = int(row.get("notification_count") or 0)
        highlight_count = int(row.get("highlight_count") or 0)
        if notification_count > 0:
            ctx.put("userroomid_notificationcount", key, u64(notification_count))
        if highlight_count > 0:
            ctx.put("userroomid_highlightcount", key, u64(highlight_count))
        ctx.count("notification_count_rows")
    ctx.detail(
        f"notification counts: rows={processed}, "
        f"written={ctx.stats.get('notification_count_rows', 0)}"
    )


def migrate_to_device(ctx: MigrationContext) -> None:
    db = ctx.source.try_db("syncapi")
    if db is None or not db.has_table("syncapi_send_to_device"):
        return
    processed = 0
    for row in db.iter_rows("syncapi_send_to_device", "id"):
        processed += 1
        ctx.progress("to-device rows", processed, every=1000)
        user_id = row.get("user_id")
        device_id = row.get("device_id")
        content_raw = row.get("content")
        if not (user_id and device_id and content_raw):
            continue
        content = parse_json_or(content_raw, None)
        if not isinstance(content, dict):
            ctx.count("to_device_invalid")
            continue
        event = {
            "type": content.get("type") or content.get("event_type") or "",
            "sender": content.get("sender") or "",
            "content": content.get("content", {}),
        }
        if not event["type"] or not event["sender"]:
            ctx.count("to_device_incomplete")
            continue
        count = ctx.next_id()
        ctx.put(
            "todeviceid_events",
            tuple_key(b(str(user_id)), b(str(device_id)), u64(count)),
            json_bytes(event),
        )
        ctx.count("to_device_events")
    ctx.detail(
        f"to-device: rows={processed}, migrated={ctx.stats.get('to_device_events', 0)}, "
        f"invalid={ctx.stats.get('to_device_invalid', 0)}, "
        f"incomplete={ctx.stats.get('to_device_incomplete', 0)}"
    )


def migrate_filters(ctx: MigrationContext) -> None:
    db = ctx.source.try_db("syncapi")
    if db is None or not db.has_table("syncapi_filter"):
        return
    processed = 0
    for row in db.iter_rows("syncapi_filter"):
        processed += 1
        localpart = row.get("localpart")
        filter_id = row.get("id")
        raw_filter = row.get("filter")
        if not localpart or filter_id is None or not raw_filter:
            continue
        user_id = ctx.user_id(str(localpart), ctx.server_name)
        if user_id not in ctx.local_users:
            continue
        try:
            filter_obj = parse_json_or(raw_filter, None)
        except Exception:
            filter_obj = None
        if not isinstance(filter_obj, dict):
            ctx.count("filters_invalid")
            continue
        ctx.put(
            "userfilterid_filter",
            tuple_key(b(user_id), b(str(int(filter_id)))),
            json_bytes(filter_obj),
        )
        ctx.count("sync_filters")
    ctx.detail(
        f"sync filters: rows={processed}, migrated={ctx.stats.get('sync_filters', 0)}, "
        f"invalid={ctx.stats.get('filters_invalid', 0)}"
    )


def migrate_sync(ctx: MigrationContext) -> None:
    if ctx.source.try_db("syncapi") is None:
        ctx.warn(
            "syncapi database unavailable; receipts, notifications, to-device messages "
            "and filters were not migrated"
        )
        return
    migrate_receipts(ctx)
    migrate_notification_counts(ctx)
    migrate_to_device(ctx)
    migrate_filters(ctx)
