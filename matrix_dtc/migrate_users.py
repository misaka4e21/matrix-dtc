"""Migrate accounts, profiles, devices, account data, pushers, 3PIDs and tokens."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import yaml

from .context import MigrationContext
from .encoding import (
    SEP,
    b,
    boolean,
    json_bytes,
    opt,
    parse_json_or,
    raw_json,
    tuple_key,
    u64,
)
from .push_rules import (
    PUSH_RULES_EVENT_TYPE,
    normalize_push_rules_content,
    validate_push_rules_content,
)


def _row_get(row: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in row:
            return row[name]
    return default


def _local_user_from_parts(ctx: MigrationContext, localpart: Any, server_name: Any) -> str | None:
    if localpart is None:
        return None
    if server_name is None:
        server_name = ctx.server_name
    user_id = ctx.user_id(str(localpart), str(server_name))
    return user_id


def migrate_accounts(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_accounts"):
        ctx.warn("userapi_accounts table not found; no local accounts migrated")
        return

    profiles: dict[tuple[str, str], dict[str, Any]] = {}
    if db.has_table("userapi_profiles"):
        for row in db.iter_rows("userapi_profiles"):
            profiles[(str(row.get("localpart")), str(row.get("server_name")))] = row

    processed = 0
    for row in db.iter_rows("userapi_accounts"):
        processed += 1
        ctx.progress("accounts rows", processed, every=500)
        localpart = str(row.get("localpart"))
        server_name = str(row.get("server_name"))
        user_id = ctx.user_id(localpart, server_name)
        ctx.account_rows[user_id] = row
        if server_name != ctx.server_name:
            ctx.warn(
                f"account {user_id} belongs to a different server name; continuwuity "
                "considers it remote and it will not be imported as a local account"
            )
            continue

        ctx.local_users.add(user_id)
        # Dendrite stores bcrypt hashes. continuwuity only verifies argon2 PHC
        # hashes, so a bcrypt hash cannot be reused. Empty value marks a shadow
        # account: existing access tokens keep working, password login does not.
        password_hash = row.get("password_hash")
        ctx.put("userid_password", b(user_id), b(""))
        if password_hash:
            ctx.count("accounts_with_unusable_bcrypt_password")

        if bool(row.get("is_deactivated") or False):
            ctx.put("userid_deactivated", b(user_id), b"")
            ctx.count("deactivated_accounts")

        account_type = int(row.get("account_type") or 1)
        if account_type == 3:
            ctx.admins.add(user_id)
        elif account_type == 4:
            ctx.count("appservice_accounts")
        elif account_type == 2:
            ctx.count("guest_accounts")

        profile = profiles.get((localpart, server_name))
        if profile:
            display_name = profile.get("display_name")
            if display_name:
                ctx.put("userid_displayname", b(user_id), b(str(display_name)))
            avatar_url = profile.get("avatar_url")
            if avatar_url:
                ctx.put("userid_avatarurl", b(user_id), b(str(avatar_url)))

        ctx.count("accounts")

    # continuwuity refuses to open a non-empty database unless the server
    # service account exists (src/service/migrations.rs).
    server_user = ctx.user_id("conduit", ctx.server_name)
    if server_user not in ctx.local_users:
        ctx.put("userid_password", b(server_user), b(""))
        ctx.local_users.add(server_user)
        ctx.count("server_user_created")
    ctx.detail(
        f"accounts: processed={processed}, local={len(ctx.local_users)}, "
        f"admins={len(ctx.admins)}"
    )


def migrate_devices(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_devices"):
        ctx.warn("userapi_devices table not found; no devices/tokens migrated")
        return

    versions: dict[str, int] = {}
    seen_devices: set[tuple[str, str]] = set()
    processed = 0
    for row in db.iter_rows("userapi_devices"):
        processed += 1
        ctx.progress("device rows", processed, every=500)
        localpart = row.get("localpart")
        server_name = row.get("server_name") or ctx.server_name
        user_id = _local_user_from_parts(ctx, localpart, server_name)
        device_id = row.get("device_id")
        if not user_id or device_id is None or str(device_id) == "":
            continue
        device_id = str(device_id)
        if user_id not in ctx.local_users:
            ctx.warn(f"device {device_id} references unknown account {user_id}; skipped")
            continue
        if (user_id, device_id) in seen_devices:
            ctx.warn(f"duplicate device row for {user_id}/{device_id}; keeping last row")
        seen_devices.add((user_id, device_id))

        session_id = row.get("session_id")
        if session_id is not None:
            try:
                ctx.device_sessions[(str(localpart), str(server_name), int(session_id))] = device_id
            except (TypeError, ValueError):
                pass

        device: dict[str, Any] = {"device_id": device_id}
        display_name = row.get("display_name")
        if display_name:
            device["display_name"] = str(display_name)
        ip = row.get("ip")
        if ip:
            device["last_seen_ip"] = str(ip)
        last_seen_ts = row.get("last_seen_ts")
        if last_seen_ts:
            try:
                device["last_seen_ts"] = int(last_seen_ts)
            except (TypeError, ValueError):
                pass

        key = tuple_key(b(user_id), b(device_id))
        ctx.put("userdeviceid_metadata", key, raw_json(device))
        ctx.count("devices")
        versions[user_id] = versions.get(user_id, 0) + 1

        access_token = row.get("access_token")
        if access_token:
            token = b(str(access_token))
            ctx.put("userdeviceid_token", key, token)
            ctx.put("token_userdeviceid", token, key)
            ctx.count("access_tokens")

    for user_id, count in versions.items():
        ctx.put("userid_devicelistversion", b(user_id), u64(count))
        ctx.put("userid_lastonetimekeyupdate", b(user_id), u64(ctx.next_id()))
    ctx.detail(
        f"devices: rows={processed}, devices={len(seen_devices)}, "
        f"access_tokens={ctx.stats.get('access_tokens', 0)}"
    )


def migrate_account_data(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_account_datas"):
        return
    processed = 0
    migrated = 0
    for row in db.iter_rows("userapi_account_datas"):
        processed += 1
        ctx.progress("account data rows", processed, every=1000)
        localpart = row.get("localpart")
        server_name = row.get("server_name") or ctx.server_name
        user_id = _local_user_from_parts(ctx, localpart, server_name)
        if not user_id or user_id not in ctx.local_users:
            continue
        room_id_raw = row.get("room_id")
        room_id = str(room_id_raw) if room_id_raw else None
        event_type = str(row.get("type") or "")
        if not event_type:
            continue
        content = parse_json_or(row.get("content"), None)
        if content is None:
            ctx.warn(
                f"invalid account data JSON for {user_id} room={room_id!r} type={event_type!r}"
            )
            continue

        if event_type == PUSH_RULES_EVENT_TYPE:
            content, fixes = normalize_push_rules_content(content, user_id)
            if fixes:
                ctx.count("push_rules_repaired")
                for fix in fixes:
                    ctx.detail(f"m.push_rules {user_id}: {fix}")
            validation_errors = validate_push_rules_content(content)
            if validation_errors:
                ctx.count("push_rules_unfixable")
                ctx.warn(
                    f"m.push_rules for {user_id} still has unsupported fields: "
                    + "; ".join(validation_errors)
                )

        event = {"type": event_type, "content": content}
        count = ctx.next_id()
        account_data_id = tuple_key(
            opt(room_id), b(user_id), u64(count), b(event_type)
        )
        ctx.put("roomuserdataid_accountdata", account_data_id, json_bytes(event))
        lookup_key = tuple_key(opt(room_id), b(user_id), b(event_type))
        ctx.put("roomusertype_roomuserdataid", lookup_key, account_data_id)
        ctx.count("account_data_events")
        migrated += 1
    ctx.detail(f"account data: rows={processed}, migrated={migrated}")


def migrate_pushers(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_pushers"):
        return
    processed = 0
    for row in db.iter_rows("userapi_pushers"):
        processed += 1
        ctx.progress("pusher rows", processed, every=500)
        user_id = _local_user_from_parts(
            ctx, row.get("localpart"), row.get("server_name") or ctx.server_name
        )
        if not user_id or user_id not in ctx.local_users:
            continue
        pushkey = row.get("pushkey")
        if not pushkey:
            continue
        kind = str(row.get("kind") or "http")
        data = parse_json_or(row.get("data"), {})
        if not isinstance(data, dict):
            data = {}
        pusher: dict[str, Any] = {
            "pushkey": str(pushkey),
            "app_id": str(row.get("app_id") or ""),
            "kind": kind,
            "data": data,
            "app_display_name": str(row.get("app_display_name") or ""),
            "device_display_name": str(row.get("device_display_name") or ""),
            "lang": str(row.get("lang") or "en"),
        }
        profile_tag = row.get("profile_tag")
        if profile_tag is not None and profile_tag != "":
            pusher["profile_tag"] = str(profile_tag)
        ctx.put(
            "senderkey_pusher",
            tuple_key(b(user_id), b(str(pushkey))),
            json_bytes(pusher),
        )
        ctx.count("pushers")

        session_id = row.get("session_id")
        if session_id is not None:
            try:
                device_id = ctx.device_sessions.get(
                    (str(row.get("localpart")), str(row.get("server_name") or ctx.server_name), int(session_id))
                )
            except (TypeError, ValueError):
                device_id = None
            if device_id:
                ctx.put("pushkey_deviceid", b(str(pushkey)), b(device_id))
    ctx.detail(f"pushers: rows={processed}, migrated={ctx.stats.get('pushers', 0)}")


def migrate_threepids(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_threepids"):
        return
    processed = 0
    for row in db.iter_rows("userapi_threepids"):
        processed += 1
        if str(row.get("medium") or "email") != "email":
            continue
        server_name = row.get("server_name") or ctx.server_name
        if str(server_name) != ctx.server_name:
            continue
        localpart = row.get("localpart")
        threepid = row.get("threepid")
        if not localpart or not threepid:
            continue
        ctx.put("localpart_email", b(str(localpart)), b(str(threepid)))
        ctx.put("email_localpart", b(str(threepid)), b(str(localpart)))
        ctx.count("email_threepids")
    ctx.detail(
        f"email threepids: rows={processed}, migrated={ctx.stats.get('email_threepids', 0)}"
    )


def _token_expires(row: dict[str, Any], ctx: MigrationContext) -> Any:
    uses_allowed = row.get("uses_allowed")
    expiry_time = row.get("expiry_time")
    completed = int(row.get("completed") or 0)
    pending = int(row.get("pending") or 0)
    uses = completed + pending

    if uses_allowed is not None:
        if expiry_time is not None:
            ctx.warn(
                "Dendrite registration token has both uses_allowed and expiry_time; "
                "continuwuity tokens support only one, keeping uses_allowed"
            )
        return {"AfterUses": int(uses_allowed)}
    if expiry_time is not None:
        ms = int(expiry_time)
        return {
            "AfterTime": {
                "secs_since_epoch": ms // 1000,
                "nanos_since_epoch": (ms % 1000) * 1_000_000,
            }
        }
    return None


def migrate_registration_tokens(ctx: MigrationContext) -> None:
    db = ctx.source.db("userapi")
    if not db.has_table("userapi_registration_tokens"):
        return
    creator = sorted(ctx.admins)[0] if ctx.admins else ctx.user_id("conduit", ctx.server_name)
    processed = 0
    for row in db.iter_rows("userapi_registration_tokens"):
        processed += 1
        token = row.get("token")
        if not token:
            continue
        completed = int(row.get("completed") or 0)
        pending = int(row.get("pending") or 0)
        uses = completed + pending
        expires = _token_expires(row, ctx)
        info: dict[str, Any] = {"creator": creator, "uses": uses}
        if expires is not None:
            info["expires"] = expires
        ctx.put("registrationtoken_info", b(str(token)), json_bytes(info))
        ctx.count("registration_tokens")
    ctx.detail(
        f"registration tokens: rows={processed}, "
        f"migrated={ctx.stats.get('registration_tokens', 0)}"
    )


def _appservice_json(registration: dict[str, Any]) -> dict[str, Any] | None:
    app_id = registration.get("id")
    if not app_id:
        return None
    namespaces_in = registration.get("namespaces") or {}
    namespaces: dict[str, list[dict[str, Any]]] = {"users": [], "aliases": [], "rooms": []}
    if isinstance(namespaces_in, dict):
        for key in ("users", "aliases", "rooms"):
            entries = namespaces_in.get(key) or []
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict) or not entry.get("regex"):
                        continue
                    item: dict[str, Any] = {
                        "regex": str(entry["regex"]),
                        "exclusive": bool(entry.get("exclusive", False)),
                    }
                    namespaces[key].append(item)
    result: dict[str, Any] = {
        "id": str(app_id),
        "as_token": str(registration.get("as_token") or ""),
        "hs_token": str(registration.get("hs_token") or ""),
        "sender_localpart": str(registration.get("sender_localpart") or ""),
        "namespaces": namespaces,
    }
    if registration.get("url"):
        result["url"] = str(registration["url"])
    result["rate_limited"] = bool(registration.get("rate_limited", False))
    result["receive_ephemeral"] = bool(registration.get("receive_ephemeral", False))
    if registration.get("protocols"):
        result["protocols"] = [str(p) for p in registration["protocols"]]
    else:
        result["protocols"] = []
    return result


def migrate_appservices(ctx: MigrationContext) -> None:
    for path in ctx.config.appservice_files:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            ctx.warn(f"failed to parse appservice config {path}: {exc}")
            continue
        if not isinstance(data, dict):
            continue
        registration = _appservice_json(data)
        if registration is None:
            ctx.warn(f"appservice config {path} has no id; skipped")
            continue
        ctx.put(
            "id_appserviceregistrations",
            b(registration["id"]),
            raw_json(registration),
        )
        sender_localpart = registration.get("sender_localpart")
        if sender_localpart:
            sender = ctx.user_id(sender_localpart, ctx.server_name)
            if sender not in ctx.local_users:
                ctx.put("userid_password", b(sender), b(""))
                ctx.local_users.add(sender)
        ctx.count("appservices")
    ctx.detail(f"appservices: migrated={ctx.stats.get('appservices', 0)}")


def migrate_users(ctx: MigrationContext) -> None:
    migrate_accounts(ctx)
    migrate_devices(ctx)
    migrate_account_data(ctx)
    migrate_pushers(ctx)
    migrate_threepids(ctx)
    migrate_registration_tokens(ctx)
    migrate_appservices(ctx)
