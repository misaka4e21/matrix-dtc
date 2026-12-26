"""Migrate E2EE device keys, one-time keys, cross-signing and key backups."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from .context import MigrationContext
from .encoding import (
    SEP,
    b,
    boolean,
    json_bytes,
    parse_json_or,
    raw_json,
    tuple_key,
    u64,
)


def _merge_signatures(
    obj: dict[str, Any],
    target_user: str,
    signatures: dict[tuple[str, str], list[tuple[str, str, str]]],
    extra_target_keys: tuple[str, ...] = (),
) -> int:
    keys = obj.get("keys")
    if not isinstance(keys, dict):
        return 0
    merged = 0
    for key_id in keys:
        entries: list[tuple[str, str, str]] = []
        for candidate in dict.fromkeys([str(key_id), *extra_target_keys]):
            entries.extend(signatures.get((target_user, candidate), []))
        for origin_user, origin_key, signature in entries:
            sigs = obj.setdefault("signatures", {})
            if not isinstance(sigs, dict):
                sigs = {}
                obj["signatures"] = sigs
            per_user = sigs.setdefault(origin_user, {})
            if not isinstance(per_user, dict):
                per_user = {}
                sigs[origin_user] = per_user
            per_user[origin_key] = signature
            merged += 1
    return merged


def _load_cross_signing(
    ctx: MigrationContext,
    signatures: dict[tuple[str, str], list[tuple[str, str, str]]],
) -> dict[str, dict[str, tuple[str, dict[str, Any]]]]:
    ks = ctx.source.keyserver_db()
    result: dict[str, dict[str, tuple[str, dict[str, Any]]]] = defaultdict(dict)
    if not ks.has_table("keyserver_cross_signing_keys"):
        return result
    purpose_by_type = {1: "master", 2: "self_signing", 3: "user_signing"}
    for row in ks.iter_rows("keyserver_cross_signing_keys"):
        user_id = row.get("user_id")
        key_type = row.get("key_type")
        key_data = row.get("key_data")
        try:
            purpose = purpose_by_type[int(key_type)]
        except (KeyError, TypeError, ValueError):
            ctx.warn(f"unknown cross-signing key_type {key_type!r} for {user_id}")
            continue
        if not user_id or not key_data:
            continue
        key_b64 = str(key_data)
        key_id = f"ed25519:{key_b64}"
        obj: dict[str, Any] = {
            "user_id": str(user_id),
            "usage": [purpose],
            "keys": {key_id: key_b64},
        }
        merged = _merge_signatures(
            obj, str(user_id), signatures, extra_target_keys=(key_b64,)
        )
        if merged == 0:
            ctx.count("cross_signing_keys_without_signatures")
        result[str(user_id)][purpose] = (key_b64, obj)
    return result


def migrate_device_and_cross_signing_keys(ctx: MigrationContext) -> None:
    ks = ctx.source.keyserver_db()
    signatures: dict[tuple[str, str], list[tuple[str, str, str]]] = defaultdict(list)
    signature_rows = 0
    if ks.has_table("keyserver_cross_signing_sigs"):
        for row in ks.iter_rows("keyserver_cross_signing_sigs"):
            signature_rows += 1
            ctx.progress("cross-signing signature rows", signature_rows, every=1000)
            origin_user = row.get("origin_user_id")
            origin_key = row.get("origin_key_id")
            target_user = row.get("target_user_id")
            target_key = row.get("target_key_id")
            signature = row.get("signature")
            if not (origin_user and origin_key and target_user and target_key and signature):
                continue
            signatures[(str(target_user), str(target_key))].append(
                (str(origin_user), str(origin_key), str(signature))
            )

    # Device keys.
    device_key_rows = 0
    if ks.has_table("keyserver_device_keys"):
        for row in ks.iter_rows("keyserver_device_keys"):
            device_key_rows += 1
            ctx.progress("device key rows", device_key_rows, every=500)
            user_id = row.get("user_id")
            device_id = row.get("device_id")
            key_json = row.get("key_json")
            if not user_id or not device_id or not key_json:
                continue
            obj = parse_json_or(key_json, None)
            if not isinstance(obj, dict):
                ctx.warn(f"invalid device keys JSON for {user_id}/{device_id}")
                continue
            _merge_signatures(
                obj, str(user_id), signatures, extra_target_keys=(str(device_id),)
            )
            ctx.put(
                "keyid_key",
                tuple_key(b(str(user_id)), b(str(device_id))),
                raw_json(obj),
            )
            ctx.users_with_keys.add(str(user_id))
            ctx.count("device_keys")
            display_name = row.get("display_name")
            if display_name:
                meta_key = tuple_key(b(str(user_id)), b(str(device_id)))
                raw_meta = ctx.store.get("userdeviceid_metadata", meta_key)
                if raw_meta is not None:
                    try:
                        meta = json.loads(raw_meta)
                        if not meta.get("display_name"):
                            meta["display_name"] = str(display_name)
                            ctx.put("userdeviceid_metadata", meta_key, json_bytes(meta))
                    except ValueError:
                        pass

    cross_signing = _load_cross_signing(ctx, signatures)
    purpose_to_map = {
        "master": "userid_masterkeyid",
        "self_signing": "userid_selfsigningkeyid",
        "user_signing": "userid_usersigningkeyid",
    }
    for user_id, purposes in cross_signing.items():
        for purpose, (key_b64, obj) in purposes.items():
            key_bytes = tuple_key(b(user_id), b(key_b64))
            ctx.put("keyid_key", key_bytes, raw_json(obj))
            ctx.put(purpose_to_map[purpose], b(user_id), key_bytes)
            ctx.count("cross_signing_keys")
            ctx.users_with_keys.add(user_id)

    # Report signatures that did not match any key we migrated.
    matched = 0
    for (target_user, target_key), items in signatures.items():
        matched += len(items)
    if matched:
        ctx.count("cross_signing_signatures_seen", matched)
    ctx.detail(
        f"device/cross-signing keys: device_key_rows={device_key_rows}, "
        f"device_keys={ctx.stats.get('device_keys', 0)}, "
        f"cross_signing_keys={ctx.stats.get('cross_signing_keys', 0)}, "
        f"signature_rows={signature_rows}"
    )


def migrate_one_time_keys(ctx: MigrationContext) -> None:
    ks = ctx.source.keyserver_db()
    if not ks.has_table("keyserver_one_time_keys"):
        return
    touched_users: set[str] = set()
    processed = 0
    for row in ks.iter_rows("keyserver_one_time_keys"):
        processed += 1
        ctx.progress("one-time key rows", processed, every=1000)
        user_id = row.get("user_id")
        device_id = row.get("device_id")
        key_id = row.get("key_id")
        algorithm = row.get("algorithm")
        key_json = row.get("key_json")
        if not (user_id and device_id and key_id and algorithm and key_json):
            continue
        full_key_id = f"{algorithm}:{key_id}"
        suffix = json.dumps(full_key_id, separators=(",", ":")).encode("utf-8")
        key = b"".join(
            [b(str(user_id)), SEP, b(str(device_id)), SEP, suffix]
        )
        ctx.put("onetimekeyid_onetimekeys", key, raw_json(key_json))
        touched_users.add(str(user_id))
        ctx.count("one_time_keys")
    for user_id in touched_users:
        ctx.put("userid_lastonetimekeyupdate", b(user_id), u64(ctx.next_id()))
    ctx.detail(
        f"one-time keys: rows={processed}, migrated={ctx.stats.get('one_time_keys', 0)}, "
        f"users={len(touched_users)}"
    )


def migrate_fallback_keys(ctx: MigrationContext) -> None:
    ks = ctx.source.keyserver_db()
    if not ks.has_table("keyserver_fallback_keys"):
        return
    processed = 0
    for row in ks.iter_rows("keyserver_fallback_keys"):
        processed += 1
        user_id = row.get("user_id")
        device_id = row.get("device_id")
        key_id = row.get("key_id")
        algorithm = row.get("algorithm")
        key_json = row.get("key_json")
        if not (user_id and device_id and key_id and algorithm and key_json):
            continue
        used = bool(row.get("used"))
        full_key_id = f"{algorithm}:{key_id}"
        key = tuple_key(b(str(user_id)), b(str(device_id)), b(str(algorithm)))
        value = (
            boolean(used)
            + SEP
            + b(full_key_id)
            + SEP
            + raw_json(key_json)
        )
        ctx.put("fallbackkeyid_fallbackkey", key, value)
        ctx.count("fallback_keys")
    ctx.detail(
        f"fallback keys: rows={processed}, migrated={ctx.stats.get('fallback_keys', 0)}"
    )


def migrate_key_backups(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    deleted_versions: set[tuple[str, str]] = set()
    version_rows = 0
    if db.has_table("userapi_key_backup_versions"):
        for row in db.iter_rows("userapi_key_backup_versions"):
            version_rows += 1
            user_id = row.get("user_id")
            version_raw = row.get("version")
            if not user_id or version_raw is None:
                continue
            version = str(int(version_raw))
            if bool(row.get("deleted") or False):
                deleted_versions.add((str(user_id), version))
                continue
            algorithm = str(row.get("algorithm") or "")
            auth_data = parse_json_or(row.get("auth_data"), {})
            key = tuple_key(b(str(user_id)), b(version))
            ctx.put(
                "backupid_algorithm",
                key,
                json_bytes({"algorithm": algorithm, "auth_data": auth_data}),
            )
            ctx.put("backupid_etag", key, u64(ctx.next_id()))
            ctx.count("key_backup_versions")

    backup_rows = 0
    if db.has_table("userapi_key_backups"):
        for row in db.iter_rows("userapi_key_backups"):
            backup_rows += 1
            ctx.progress("key backup session rows", backup_rows, every=1000)
            user_id = row.get("user_id")
            version_raw = row.get("version")
            room_id = row.get("room_id")
            session_id = row.get("session_id")
            if not (user_id and version_raw is not None and room_id and session_id):
                continue
            version = str(int(version_raw))
            if (str(user_id), version) in deleted_versions:
                continue
            session_data = parse_json_or(row.get("session_data"), None)
            if session_data is None:
                ctx.warn(
                    f"invalid key backup session_data for {user_id} version={version} "
                    f"room={room_id} session={session_id}"
                )
                continue
            data = {
                "first_message_index": int(row.get("first_message_index") or 0),
                "forwarded_count": int(row.get("forwarded_count") or 0),
                "is_verified": bool(row.get("is_verified") or False),
                "session_data": session_data,
            }
            key = tuple_key(
                b(str(user_id)),
                b(version),
                b(str(room_id)),
                b(str(session_id)),
            )
            ctx.put("backupkeyid_backup", key, json_bytes(data))
            ctx.count("key_backup_sessions")
    ctx.detail(
        f"key backups: version_rows={version_rows}, "
        f"versions={ctx.stats.get('key_backup_versions', 0)}, "
        f"session_rows={backup_rows}, "
        f"sessions={ctx.stats.get('key_backup_sessions', 0)}"
    )


def migrate_key_changes(ctx: MigrationContext) -> None:
    ks = ctx.source.keyserver_db()
    seen_users: set[str] = set()
    change_rows = 0
    if ks.has_table("keyserver_key_changes"):
        for row in ks.iter_rows("keyserver_key_changes", "change_id"):
            change_rows += 1
            ctx.progress("key change rows", change_rows, every=1000)
            user_id = row.get("user_id")
            if not user_id:
                continue
            count = ctx.next_id()
            ctx.put(
                "keychangeid_userid",
                tuple_key(b(str(user_id)), u64(count)),
                b(str(user_id)),
            )
            seen_users.add(str(user_id))
            ctx.count("key_change_entries")

    for user_id in sorted(ctx.users_with_keys - seen_users):
        count = ctx.next_id()
        ctx.put(
            "keychangeid_userid",
            tuple_key(b(user_id), u64(count)),
            b(user_id),
        )
        ctx.count("key_change_entries")
    ctx.detail(
        f"key changes: rows={change_rows}, entries={ctx.stats.get('key_change_entries', 0)}"
    )


def migrate_e2ee(ctx: MigrationContext) -> None:
    ks = ctx.source.keyserver_db()
    if not any(
        ks.has_table(name)
        for name in (
            "keyserver_device_keys",
            "keyserver_one_time_keys",
            "keyserver_fallback_keys",
            "keyserver_cross_signing_keys",
        )
    ):
        ctx.warn(
            "keyserver tables were not found in the configured key server database; "
            "no E2EE keys were migrated"
        )
    migrate_device_and_cross_signing_keys(ctx)
    migrate_one_time_keys(ctx)
    migrate_fallback_keys(ctx)
    migrate_key_backups(ctx)
    migrate_key_changes(ctx)
