from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from matrix_dtc.config import DendriteConfig, ed25519_pkcs8_der_v1
from matrix_dtc.context import MigrationContext
from matrix_dtc.counter import Counter
from matrix_dtc.db import DendriteSource
from matrix_dtc.encoding import (
    SEP,
    compressed_state_event,
    u64,
)
from matrix_dtc.migrate_admin_room import (
    migrate_admin_room,
    reference_hash_v10,
)
from matrix_dtc.migrate_e2ee import migrate_e2ee
from matrix_dtc.migrate_global import finalize_global, initialize_global
from matrix_dtc.migrate_media import migrate_media
from matrix_dtc.migrate_rooms import migrate_rooms
from matrix_dtc.migrate_sync import migrate_sync
from matrix_dtc.migrate_users import migrate_users
from matrix_dtc.store import MemoryStore
from matrix_dtc.verify import verify_migration


SERVER = "example.org"
ALICE = f"@alice:{SERVER}"
BOB = f"@bob:{SERVER}"
CHARLIE = "@charlie:remote.org"
ROOM_ID = f"!room:{SERVER}"


def _mkdir_db(path: Path, statements: list[str]) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    for statement in statements:
        conn.execute(statement)
    conn.commit()
    return conn


def _event_json(
    event_id: str,
    room_id: str,
    sender: str,
    event_type: str,
    content: dict,
    depth: int,
    prev_events: list[str],
    state_key: str | None = None,
    ts: int = 1700000000000,
    unsigned: dict | None = None,
) -> str:
    obj = {
        "room_id": room_id,
        "sender": sender,
        "type": event_type,
        "content": content,
        "origin_server_ts": ts + depth,
        "depth": depth,
        "prev_events": prev_events,
        "auth_events": [],
        "hashes": {"sha256": "dGVzdA"},
        "signatures": {SERVER: {"ed25519:test": "c2ln"}},
    }
    if state_key is not None:
        obj["state_key"] = state_key
    if unsigned:
        obj["unsigned"] = unsigned
    return json.dumps(obj, separators=(",", ":"))


def _legacy_push_rules_event() -> dict:
    return {
        "type": "m.push_rules",
        "content": {
            "global": {
                "override": [
                    {
                        "rule_id": ".m.rule.tombstone",
                        "default": True,
                        "enabled": True,
                        "conditions": [
                            {"kind": "event_match", "key": "state_key"}
                        ],
                        "actions": ["notify"],
                    }
                ],
                "content": [
                    {
                        "rule_id": ".m.rule.contains_user_name",
                        "default": True,
                        "enabled": True,
                        "conditions": [
                            {"kind": "event_match", "key": "content.body"}
                        ],
                        "actions": ["notify"],
                    }
                ],
            }
        },
    }


class FakeDeployment:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.media_hash = None

    def build(self) -> Path:
        root = self.root
        # Signing key.
        seed = bytes(range(32))
        key_pem = (
            "-----BEGIN MATRIX PRIVATE KEY-----\n"
            "Key-ID: ed25519:testkey\n"
            + base64.b64encode(seed).decode()
            + "\n-----END MATRIX PRIVATE KEY-----\n"
        )
        (root / "matrix_key.pem").write_text(key_pem, encoding="utf-8")

        # Appservice registration.
        (root / "appservice.yaml").write_text(
            "id: bridge\n"
            "url: http://bridge.example/\n"
            "as_token: as_token_value\n"
            "hs_token: hs_token_value\n"
            "sender_localpart: bridgebot\n"
            "rate_limited: false\n"
            "namespaces:\n"
            "  users:\n"
            "    - regex: '@bridge_.*'\n"
            "      exclusive: true\n"
            "  aliases:\n"
            "    - regex: '#bridge_.*'\n"
            "      exclusive: true\n",
            encoding="utf-8",
        )

        config = {
            "version": 2,
            "global": {
                "server_name": SERVER,
                "private_key": "matrix_key.pem",
                "old_private_keys": [
                    {
                        "public_key": base64.b64encode(bytes([7] * 32)).decode(),
                        "key_id": "ed25519:old",
                        "expired_at": 1600000000000,
                    }
                ],
            },
            "room_server": {
                "default_room_version": "10",
                "database": {"connection_string": "file:roomserver.db"},
            },
            "user_api": {
                "account_database": {"connection_string": "file:userapi_accounts.db"},
            },
            "key_server": {"database": {"connection_string": "file:keyserver.db"}},
            "media_api": {
                "database": {"connection_string": "file:mediaapi.db"},
                "base_path": "./media_store",
                "max_file_size_bytes": 10485760,
            },
            "sync_api": {"database": {"connection_string": "file:syncapi.db"}},
            "app_service_api": {"config_files": ["appservice.yaml"]},
            "client_api": {
                "registration_disabled": False,
                "registration_requires_token": True,
            },
        }
        import yaml

        config_path = root / "dendrite.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")

        self._build_userapi(root / "userapi_accounts.db")
        self._build_keyserver(root / "keyserver.db")
        self._build_roomserver(root / "roomserver.db")
        self._build_media(root / "mediaapi.db")
        self._build_sync(root / "syncapi.db")
        return config_path

    def _build_userapi(self, path: Path) -> None:
        conn = _mkdir_db(
            path,
            [
                "CREATE TABLE userapi_accounts (localpart TEXT, server_name TEXT, "
                "created_ts BIGINT, password_hash TEXT, appservice_id TEXT, "
                "is_deactivated BOOLEAN, account_type INTEGER)",
                "CREATE TABLE userapi_profiles (localpart TEXT, server_name TEXT, "
                "display_name TEXT, avatar_url TEXT)",
                "CREATE TABLE userapi_devices (access_token TEXT, session_id INTEGER, "
                "device_id TEXT, localpart TEXT, server_name TEXT, created_ts BIGINT, "
                "display_name TEXT, last_seen_ts BIGINT, ip TEXT, user_agent TEXT)",
                "CREATE TABLE userapi_account_datas (localpart TEXT, server_name TEXT, "
                "room_id TEXT, type TEXT, content TEXT)",
                "CREATE TABLE userapi_pushers (id INTEGER, localpart TEXT, "
                "server_name TEXT, session_id INTEGER, profile_tag TEXT, kind TEXT, "
                "app_id TEXT, app_display_name TEXT, device_display_name TEXT, "
                "pushkey TEXT, pushkey_ts_ms BIGINT, lang TEXT, data TEXT)",
                "CREATE TABLE userapi_threepids (threepid TEXT, medium TEXT, "
                "localpart TEXT, server_name TEXT)",
                "CREATE TABLE userapi_registration_tokens (token TEXT, pending BIGINT, "
                "completed BIGINT, uses_allowed BIGINT, expiry_time BIGINT)",
                "CREATE TABLE userapi_key_backup_versions (user_id TEXT, version INTEGER, "
                "algorithm TEXT, auth_data TEXT, etag TEXT, deleted INTEGER)",
                "CREATE TABLE userapi_key_backups (user_id TEXT, room_id TEXT, "
                "session_id TEXT, version TEXT, first_message_index INTEGER, "
                "forwarded_count INTEGER, is_verified BOOLEAN, session_data TEXT)",
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_accounts VALUES (?,?,?,?,?,?,?)",
            [
                ("alice", SERVER, 1000, "$2a$10$bcrypt", None, 0, 3),
                ("bob", SERVER, 1000, "$2a$10$bcrypt", None, 1, 1),
                ("bridgebot", SERVER, 1000, None, "bridge", 0, 4),
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_profiles VALUES (?,?,?,?)",
            [
                ("alice", SERVER, "Alice", f"mxc://{SERVER}/avatar"),
                ("bob", SERVER, "Bob", None),
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_devices VALUES (?,?,?,?,?,?,?,?,?,?)",
            [
                ("token_alice", 1, "ALICEDEV", "alice", SERVER, 1000, "Alice Phone", 2000, "127.0.0.1", "test"),
                ("token_bob", 2, "BOBDEV", "bob", SERVER, 1000, "Bob Laptop", 2000, "127.0.0.2", "test"),
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_account_datas VALUES (?,?,?,?,?)",
            [
                ("alice", SERVER, "", "m.direct", json.dumps({"@bob:example.org": [ROOM_ID]})),
                ("alice", SERVER, ROOM_ID, "m.fully_read", json.dumps({"event_id": "$msg"})),
                (
                    "alice",
                    SERVER,
                    "",
                    "m.push_rules",
                    json.dumps(
                        {
                            "global": {
                                "override": [
                                    {
                                        "rule_id": ".m.rule.master",
                                        "default": True,
                                        "enabled": False,
                                        "actions": [],
                                    },
                                    {
                                        "rule_id": ".m.rule.tombstone",
                                        "default": True,
                                        "enabled": True,
                                        "conditions": [
                                            {
                                                "kind": "event_match",
                                                "key": "type",
                                                "pattern": "m.room.tombstone",
                                            },
                                            {
                                                "kind": "event_match",
                                                "key": "state_key",
                                            },
                                        ],
                                        "actions": ["notify"],
                                    },
                                ],
                                "content": [
                                    {
                                        "rule_id": ".m.rule.contains_user_name",
                                        "default": True,
                                        "enabled": True,
                                        "conditions": [
                                            {
                                                "kind": "event_match",
                                                "key": "content.body",
                                            }
                                        ],
                                        "actions": [
                                            "notify",
                                            {
                                                "set_tweak": "sound",
                                                "value": "default",
                                            },
                                            {"set_tweak": "highlight"},
                                        ],
                                    }
                                ],
                            }
                        }
                    ),
                ),
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_pushers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    1,
                    "alice",
                    SERVER,
                    1,
                    "phone",
                    "http",
                    "org.example.app",
                    "Example App",
                    "Alice Phone",
                    "pushkey123",
                    0,
                    "en",
                    json.dumps({"url": "https://push.example/notify", "format": "event_id_only"}),
                )
            ],
        )
        conn.executemany(
            "INSERT INTO userapi_threepids VALUES (?,?,?,?)",
            [("alice@example.org", "email", "alice", SERVER)],
        )
        conn.executemany(
            "INSERT INTO userapi_registration_tokens VALUES (?,?,?,?,?)",
            [("regtoken", 0, 1, 5, None)],
        )
        conn.executemany(
            "INSERT INTO userapi_key_backup_versions VALUES (?,?,?,?,?,?)",
            [(ALICE, 1, "m.megolm_backup.v1.curve25519-aes-sha2", json.dumps({"public_key": "abc"}), "etag", 0)],
        )
        conn.executemany(
            "INSERT INTO userapi_key_backups VALUES (?,?,?,?,?,?,?,?)",
            [(ALICE, ROOM_ID, "session1", "1", 0, 1, 1, json.dumps({"key": "secret"}))],
        )
        conn.commit()
        conn.close()

    def _build_keyserver(self, path: Path) -> None:
        conn = _mkdir_db(
            path,
            [
                "CREATE TABLE keyserver_device_keys (user_id TEXT, device_id TEXT, "
                "ts_added_secs BIGINT, key_json TEXT, stream_id BIGINT, display_name TEXT)",
                "CREATE TABLE keyserver_one_time_keys (user_id TEXT, device_id TEXT, "
                "key_id TEXT, algorithm TEXT, ts_added_secs BIGINT, key_json TEXT)",
                "CREATE TABLE keyserver_fallback_keys (user_id TEXT, device_id TEXT, "
                "key_id TEXT, algorithm TEXT, ts_added_secs BIGINT, key_json TEXT, used BOOLEAN)",
                "CREATE TABLE keyserver_cross_signing_keys (user_id TEXT, key_type INTEGER, "
                "key_data TEXT)",
                "CREATE TABLE keyserver_cross_signing_sigs (origin_user_id TEXT, "
                "origin_key_id TEXT, target_user_id TEXT, target_key_id TEXT, signature TEXT)",
                "CREATE TABLE keyserver_key_changes (change_id INTEGER PRIMARY KEY, user_id TEXT)",
            ],
        )
        device_keys = {
            "user_id": ALICE,
            "device_id": "ALICEDEV",
            "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
            "keys": {"ed25519:ALICEDEV": "devicepubkey"},
            "signatures": {ALICE: {"ed25519:ALICEDEV": "devicesig"}},
        }
        conn.execute(
            "INSERT INTO keyserver_device_keys VALUES (?,?,?,?,?,?)",
            (ALICE, "ALICEDEV", 1000, json.dumps(device_keys), 1, "Alice Phone"),
        )
        conn.execute(
            "INSERT INTO keyserver_one_time_keys VALUES (?,?,?,?,?,?)",
            (ALICE, "ALICEDEV", "AAAAAQ", "signed_curve25519", 1000, json.dumps({"key": "otk"})),
        )
        conn.execute(
            "INSERT INTO keyserver_fallback_keys VALUES (?,?,?,?,?,?,?)",
            (ALICE, "ALICEDEV", "AAAAAg", "signed_curve25519", 1000, json.dumps({"key": "fb"}), 0),
        )
        master_key_b64 = "bWFzdGVya2V5"
        conn.execute(
            "INSERT INTO keyserver_cross_signing_keys VALUES (?,?,?)",
            (ALICE, 1, master_key_b64),
        )
        conn.execute(
            "INSERT INTO keyserver_cross_signing_sigs VALUES (?,?,?,?,?)",
            (ALICE, "ed25519:master", ALICE, "ed25519:ALICEDEV", "crosssig"),
        )
        conn.execute(
            "INSERT INTO keyserver_cross_signing_sigs VALUES (?,?,?,?,?)",
            (ALICE, "ed25519:master", ALICE, "ed25519:bWFzdGVya2V5", "masterself"),
        )
        conn.execute("INSERT INTO keyserver_key_changes VALUES (1, ?)", (ALICE,))
        conn.commit()
        conn.close()

    def _build_roomserver(self, path: Path) -> None:
        conn = _mkdir_db(
            path,
            [
                "CREATE TABLE roomserver_event_types (event_type_nid INTEGER PRIMARY KEY, event_type TEXT)",
                "CREATE TABLE roomserver_event_state_keys (event_state_key_nid INTEGER PRIMARY KEY, event_state_key TEXT)",
                "CREATE TABLE roomserver_rooms (room_nid INTEGER PRIMARY KEY, room_id TEXT, "
                "latest_event_nids TEXT, state_snapshot_nid INTEGER, room_version TEXT)",
                "CREATE TABLE roomserver_events (event_nid INTEGER PRIMARY KEY, "
                "room_nid INTEGER, event_type_nid INTEGER, event_state_key_nid INTEGER, "
                "sent_to_output BOOLEAN, state_snapshot_nid INTEGER, depth INTEGER, "
                "event_id TEXT, auth_event_nids TEXT, is_rejected BOOLEAN)",
                "CREATE TABLE roomserver_event_json (event_nid INTEGER PRIMARY KEY, event_json TEXT)",
                "CREATE TABLE roomserver_state_snapshots (state_snapshot_nid INTEGER PRIMARY KEY, "
                "state_snapshot_hash BLOB, room_nid INTEGER, state_block_nids TEXT)",
                "CREATE TABLE roomserver_state_block (state_block_nid INTEGER PRIMARY KEY, "
                "state_block_hash BLOB, event_nids TEXT)",
                "CREATE TABLE roomserver_membership (room_nid INTEGER, target_nid INTEGER, "
                "sender_nid INTEGER, membership_nid INTEGER, event_nid INTEGER, "
                "target_local BOOLEAN, forgotten BOOLEAN)",
                "CREATE TABLE roomserver_invites (invite_event_id TEXT, room_nid INTEGER, "
                "target_nid INTEGER, sender_nid INTEGER, retired BOOLEAN, invite_event_json TEXT)",
                "CREATE TABLE roomserver_room_aliases (alias TEXT, room_id TEXT, creator_id TEXT)",
                "CREATE TABLE roomserver_published (room_id TEXT, appservice_id TEXT, "
                "network_id TEXT, published BOOLEAN)",
            ],
        )
        conn.executemany(
            "INSERT INTO roomserver_event_types VALUES (?,?)",
            [
                (1, "m.room.create"),
                (2, "m.room.power_levels"),
                (3, "m.room.join_rules"),
                (5, "m.room.member"),
                (8, "m.room.message"),
                (9, "m.room.name"),
                (10, "m.room.encryption"),
            ],
        )
        conn.executemany(
            "INSERT INTO roomserver_event_state_keys VALUES (?,?)",
            [
                (1, ""),
                (2, ALICE),
                (3, BOB),
                (4, CHARLIE),
            ],
        )
        conn.execute(
            "INSERT INTO roomserver_rooms VALUES (1, ?, ?, 6, ?)",
            (ROOM_ID, "[6]", "10"),
        )
        events = [
            (1, 1, 1, 1, 0, 1, 1, "$create", "[]", 0),
            (2, 1, 5, 2, 0, 2, 2, "$alicejoin", "[]", 0),
            (3, 1, 5, 3, 0, 3, 3, "$bobjoin", "[]", 0),
            (4, 1, 8, 0, 0, 4, 4, "$msg", "[]", 0),
            (5, 1, 9, 1, 0, 4, 5, "$name", "[]", 0),
            (6, 1, 5, 4, 0, 5, 6, "$charlieinvite", "[]", 0),
        ]
        conn.executemany("INSERT INTO roomserver_events VALUES (?,?,?,?,?,?,?,?,?,?)", events)
        event_json = {
            1: _event_json("$create", ROOM_ID, ALICE, "m.room.create", {"creator": ALICE}, 1, []),
            2: _event_json(
                "$alicejoin", ROOM_ID, ALICE, "m.room.member",
                {"membership": "join"}, 2, ["$create"], state_key=ALICE,
                unsigned={"age": 10, "prev_content": {"membership": "leave"}},
            ),
            3: _event_json(
                "$bobjoin", ROOM_ID, BOB, "m.room.member",
                {"membership": "join"}, 3, ["$alicejoin"], state_key=BOB,
            ),
            4: _event_json(
                "$msg", ROOM_ID, ALICE, "m.room.message",
                {"msgtype": "m.text", "body": "hello"}, 4, ["$bobjoin"],
            ),
            5: _event_json(
                "$name", ROOM_ID, ALICE, "m.room.name",
                {"name": "Test Room"}, 5, ["$msg"], state_key="",
            ),
            6: _event_json(
                "$charlieinvite", ROOM_ID, ALICE, "m.room.member",
                {"membership": "invite"}, 6, ["$name"], state_key=CHARLIE,
            ),
        }
        conn.executemany(
            "INSERT INTO roomserver_event_json VALUES (?,?)",
            [(nid, value) for nid, value in event_json.items()],
        )
        snapshots = [
            (1, b"1", 1, "[]"),
            (2, b"2", 1, "[2]"),
            (3, b"3", 1, "[2,3]"),
            (4, b"4", 1, "[2,3,4]"),
            (5, b"5", 1, "[2,3,4,5]"),
            (6, b"6", 1, "[2,3,4,5,6]"),
        ]
        conn.executemany(
            "INSERT INTO roomserver_state_snapshots VALUES (?,?,?,?)",
            snapshots,
        )
        blocks = [
            (1, b"b1", "[]"),
            (2, b"b2", "[1]"),
            (3, b"b3", "[2]"),
            (4, b"b4", "[3]"),
            (5, b"b5", "[5]"),
            (6, b"b6", "[6]"),
        ]
        conn.executemany("INSERT INTO roomserver_state_block VALUES (?,?,?)", blocks)
        conn.executemany(
            "INSERT INTO roomserver_membership VALUES (?,?,?,?,?,?,?)",
            [
                (1, 2, 2, 3, 2, 1, 0),
                (1, 3, 2, 3, 3, 1, 0),
                (1, 4, 2, 2, 6, 0, 0),
            ],
        )
        invite_obj = json.loads(event_json[6])
        invite_obj["unsigned"] = {
            "invite_room_state": [
                {"type": "m.room.create", "state_key": "", "sender": ALICE, "content": {"creator": ALICE}},
                {"type": "m.room.name", "state_key": "", "sender": ALICE, "content": {"name": "Test Room"}},
            ]
        }
        conn.execute(
            "INSERT INTO roomserver_invites VALUES (?,?,?,?,?,?)",
            ("$charlieinvite", 1, 4, 2, 0, json.dumps(invite_obj)),
        )
        conn.execute(
            "INSERT INTO roomserver_room_aliases VALUES (?,?,?)",
            (f"#test:{SERVER}", ROOM_ID, ALICE),
        )
        conn.execute(
            "INSERT INTO roomserver_published VALUES (?,?,?,?)",
            (ROOM_ID, "", "", 1),
        )
        conn.commit()
        conn.close()

    def _build_media(self, path: Path) -> None:
        payload = b"fake-png-data"
        digest = hashlib.sha256(payload).digest()
        media_hash = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        media_id = "mediaabc"
        source = self.root / "media_store" / media_hash[0] / media_hash[1] / media_hash[2:] / "file"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        self.media_hash = media_hash

        conn = _mkdir_db(
            path,
            [
                "CREATE TABLE mediaapi_media_repository (media_id TEXT, media_origin TEXT, "
                "content_type TEXT, file_size_bytes INTEGER, creation_ts INTEGER, "
                "upload_name TEXT, base64hash TEXT, user_id TEXT)",
                "CREATE TABLE mediaapi_thumbnail (media_id TEXT, media_origin TEXT, "
                "content_type TEXT, file_size_bytes INTEGER, creation_ts INTEGER, "
                "width INTEGER, height INTEGER, resize_method TEXT)",
            ],
        )
        conn.execute(
            "INSERT INTO mediaapi_media_repository VALUES (?,?,?,?,?,?,?,?)",
            (media_id, SERVER, "image/png", len(payload), 1000, "image.png", media_hash, ALICE),
        )
        conn.execute(
            "INSERT INTO mediaapi_thumbnail VALUES (?,?,?,?,?,?,?,?)",
            (media_id, SERVER, "image/png", 10, 1000, 96, 96, "crop"),
        )
        conn.commit()
        conn.close()

    def _build_sync(self, path: Path) -> None:
        conn = _mkdir_db(
            path,
            [
                "CREATE TABLE syncapi_receipts (id INTEGER, room_id TEXT, receipt_type TEXT, "
                "user_id TEXT, event_id TEXT, receipt_ts BIGINT)",
                "CREATE TABLE syncapi_notification_data (id INTEGER, user_id TEXT, "
                "room_id TEXT, notification_count BIGINT, highlight_count BIGINT)",
                "CREATE TABLE syncapi_send_to_device (id INTEGER, user_id TEXT, "
                "device_id TEXT, content TEXT)",
            ],
        )
        conn.execute(
            "INSERT INTO syncapi_receipts VALUES (?,?,?,?,?,?)",
            (1, ROOM_ID, "m.read", ALICE, "$msg", 1700000000123),
        )
        conn.execute(
            "INSERT INTO syncapi_notification_data VALUES (?,?,?,?,?)",
            (1, ALICE, ROOM_ID, 2, 1),
        )
        conn.execute(
            "INSERT INTO syncapi_send_to_device VALUES (?,?,?,?)",
            (1, ALICE, "ALICEDEV", json.dumps({
                "sender": BOB,
                "type": "m.room_key_request",
                "content": {"action": "request"},
            })),
        )
        conn.commit()
        conn.close()


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="d2cw-test-")
        self.root = Path(self._tmp.name)
        self.config_path = FakeDeployment(self.root).build()
        self.config = DendriteConfig.load(self.config_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_memory_migration(self):
        source = DendriteSource(self.config.component_dsns(), self.config.workdir)
        store = MemoryStore()
        key_id, seed = self.config.signing_key
        ctx = MigrationContext(
            config=self.config,
            source=source,
            store=store,
            counter=Counter(),
            database_path=self.root / "cw-data",
            dry_run=True,
        )
        initialize_global(ctx, key_id, seed)
        migrate_users(ctx)
        migrate_e2ee(ctx)
        migrate_rooms(ctx)
        migrate_admin_room(ctx)
        migrate_media(ctx)
        migrate_sync(ctx)
        finalize_global(ctx)
        return ctx, store, source

    def test_full_migration(self) -> None:
        ctx, store, source = self._run_memory_migration()
        try:
            # Users and devices.
            self.assertIn(ALICE.encode(), store.maps["userid_password"])
            self.assertIn(BOB.encode(), store.maps["userid_deactivated"])
            self.assertIn(f"@conduit:{SERVER}".encode(), store.maps["userid_password"])
            self.assertEqual(
                store.maps["userid_displayname"][ALICE.encode()], b"Alice"
            )
            device_key = ALICE.encode() + SEP + b"ALICEDEV"
            self.assertIn(device_key, store.maps["userdeviceid_metadata"])
            self.assertEqual(
                store.maps["userdeviceid_token"][device_key], b"token_alice"
            )
            self.assertEqual(
                store.maps["token_userdeviceid"][b"token_alice"], device_key
            )
            device_meta = json.loads(store.maps["userdeviceid_metadata"][device_key])
            self.assertEqual(device_meta["device_id"], "ALICEDEV")
            self.assertEqual(device_meta["display_name"], "Alice Phone")

            # Account data.
            global_key = b"" + SEP + ALICE.encode() + SEP + b"m.direct"
            self.assertIn(global_key, store.maps["roomusertype_roomuserdataid"])
            account_id = store.maps["roomusertype_roomuserdataid"][global_key]
            event = json.loads(store.maps["roomuserdataid_accountdata"][account_id])
            self.assertEqual(event["type"], "m.direct")
            self.assertIsInstance(event["content"], dict)

            push_rules_key = b"" + SEP + ALICE.encode() + SEP + b"m.push_rules"
            self.assertIn(push_rules_key, store.maps["roomusertype_roomuserdataid"])
            push_rules_id = store.maps["roomusertype_roomuserdataid"][push_rules_key]
            push_rules_event = json.loads(
                store.maps["roomuserdataid_accountdata"][push_rules_id]
            )
            ruleset = push_rules_event["content"]["global"]
            tombstone = ruleset["override"][1]
            self.assertEqual(tombstone["conditions"][1]["pattern"], "")
            content_rule = ruleset["content"][0]
            self.assertEqual(content_rule["pattern"], "alice")
            self.assertNotIn("conditions", content_rule)
            self.assertEqual(ctx.stats["push_rules_repaired"], 1)

            # E2EE.
            self.assertIn(device_key, store.maps["keyid_key"])
            otk_key = (
                ALICE.encode()
                + SEP
                + b"ALICEDEV"
                + SEP
                + json.dumps("signed_curve25519:AAAAAQ").encode()
            )
            self.assertEqual(
                json.loads(store.maps["onetimekeyid_onetimekeys"][otk_key]),
                {"key": "otk"},
            )
            fallback_key = ALICE.encode() + SEP + b"ALICEDEV" + SEP + b"signed_curve25519"
            fallback_value = store.maps["fallbackkeyid_fallbackkey"][fallback_key]
            self.assertTrue(fallback_value.startswith(b"\x00" + SEP + b"signed_curve25519:AAAAAg" + SEP))

            # Cross-signing key + merged signature.
            cross_key = ALICE.encode() + SEP + b"bWFzdGVya2V5"
            self.assertIn(cross_key, store.maps["keyid_key"])
            cross_obj = json.loads(store.maps["keyid_key"][cross_key])
            self.assertEqual(cross_obj["usage"], ["master"])
            self.assertEqual(
                cross_obj["signatures"][ALICE]["ed25519:master"], "masterself"
            )
            device_obj = json.loads(store.maps["keyid_key"][device_key])
            self.assertEqual(
                device_obj["signatures"][ALICE]["ed25519:master"], "crosssig"
            )
            self.assertEqual(
                store.maps["userid_masterkeyid"][ALICE.encode()], cross_key
            )

            # Key backup.
            backup_key = ALICE.encode() + SEP + b"1"
            self.assertIn(backup_key, store.maps["backupid_algorithm"])
            backup_session_key = (
                ALICE.encode() + SEP + b"1" + SEP + ROOM_ID.encode() + SEP + b"session1"
            )
            self.assertIn(backup_session_key, store.maps["backupkeyid_backup"])

            # Rooms, events, state.
            self.assertEqual(len(store.maps["pduid_pdu"]), 15)
            self.assertEqual(len(store.maps["eventid_pduid"]), 15)
            self.assertEqual(len(store.maps["roomid_shortroomid"]), 2)
            self.assertEqual(len(store.maps["roomid_shortstatehash"]), 2)
            self.assertEqual(len(store.maps["shortstatehash_statediff"]), 15)
            self.assertIn(b"$msg", store.maps["eventid_pduid"])
            pdu_id = store.maps["eventid_pduid"][b"$msg"]
            pdu_obj = json.loads(store.maps["pduid_pdu"][pdu_id])
            self.assertEqual(pdu_obj["event_id"], "$msg")
            self.assertEqual(pdu_obj["room_id"], ROOM_ID)
            alice_join_pdu = json.loads(
                store.maps["pduid_pdu"][store.maps["eventid_pduid"][b"$alicejoin"]]
            )
            self.assertNotIn("unsigned", alice_join_pdu)

            # Memberships and invite state.
            joined_key = ROOM_ID.encode() + SEP + ALICE.encode()
            self.assertIn(joined_key, store.maps["roomuserid_joined"])
            self.assertIn(
                ALICE.encode() + SEP + ROOM_ID.encode(), store.maps["userroomid_joined"]
            )
            invite_state = json.loads(
                store.maps["userroomid_invitestate"][CHARLIE.encode() + SEP + ROOM_ID.encode()]
            )
            self.assertEqual(invite_state[0]["type"], "m.room.create")
            self.assertEqual(invite_state[1]["type"], "m.room.name")
            self.assertEqual(
                store.maps["userroomid_invitesender"][CHARLIE.encode() + SEP + ROOM_ID.encode()],
                ALICE.encode(),
            )
            self.assertEqual(
                int.from_bytes(store.maps["roomid_joinedcount"][ROOM_ID.encode()], "big"),
                2,
            )
            self.assertEqual(
                int.from_bytes(store.maps["roomid_invitedcount"][ROOM_ID.encode()], "big"),
                1,
            )

            # Alias and directory.
            self.assertEqual(store.maps["alias_roomid"][b"test"], ROOM_ID.encode())
            self.assertIn(ROOM_ID.encode(), store.maps["publicroomids"])

            # Automatically created admin room.
            admin_room_id = store.maps["alias_roomid"][b"admins"].decode()
            self.assertTrue(admin_room_id.startswith("!"))
            self.assertTrue(admin_room_id.endswith(f":{SERVER}"))
            self.assertEqual(
                store.maps["alias_userid"][b"admins"],
                f"@conduit:{SERVER}".encode(),
            )
            self.assertIn(
                f"@conduit:{SERVER}".encode()
                + SEP
                + admin_room_id.encode(),
                store.maps["userroomid_joined"],
            )
            admin_events = []
            for pdu_id, raw in store.maps["pduid_pdu"].items():
                obj = json.loads(raw)
                if obj.get("room_id") == admin_room_id:
                    admin_events.append(obj)
            self.assertEqual(len(admin_events), 9)
            admin_events.sort(key=lambda ev: ev["depth"])
            types = [ev["type"] for ev in admin_events]
            self.assertEqual(
                types,
                [
                    "m.room.create",
                    "m.room.member",
                    "m.room.power_levels",
                    "m.room.join_rules",
                    "m.room.history_visibility",
                    "m.room.guest_access",
                    "m.room.name",
                    "m.room.topic",
                    "m.room.canonical_alias",
                ],
            )
            self.assertEqual(
                admin_events[0]["content"]["room_version"], "10"
            )
            self.assertEqual(
                admin_events[0]["content"]["creator"], f"@conduit:{SERVER}"
            )
            self.assertEqual(
                admin_events[8]["content"]["alias"], f"#admins:{SERVER}"
            )
            self.assertEqual(
                admin_events[2]["content"]["users"][f"@conduit:{SERVER}"],
                9007199254740991,
            )
            # Verify event IDs, content hashes, and signatures for all admin events.
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            from matrix_dtc.migrate_admin_room import (
                _content_hash,
                _redact_for_v10,
                canonical_json,
            )

            signing_key_id, seed = self.config.signing_key
            private_key = Ed25519PrivateKey.from_private_bytes(seed)
            public_key = private_key.public_key()
            key_version = signing_key_id.split(":", 1)[1]
            for ev in admin_events:
                self.assertEqual(ev["event_id"], "$" + reference_hash_v10(ev))
                self.assertEqual(ev["hashes"]["sha256"], _content_hash(ev))
                sig_b64 = ev["signatures"][SERVER][f"ed25519:{key_version}"]
                signature = base64.b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
                signed = _redact_for_v10(
                    {k: v for k, v in ev.items() if k != "event_id"}
                )
                public_key.verify(signature, canonical_json(signed))

            # Media.
            media_keys = list(store.maps["mediaid_file"].keys())
            self.assertEqual(len(media_keys), 1)
            parts = media_keys[0].split(SEP)
            self.assertEqual(parts[0], f"mxc://{SERVER}/mediaabc".encode())
            self.assertEqual(parts[1], b"\x00\x00\x00\x00\x00\x00\x00\x00")
            self.assertEqual(
                parts[2],
                b"inline; filename*=utf-8''image.png",
            )
            self.assertEqual(parts[3], b"image/png")
            self.assertIn(
                f"mxc://{SERVER}/mediaabc".encode() + SEP + ALICE.encode(),
                store.maps["mediaid_user"],
            )

            # Receipts, notifications, to-device.
            self.assertEqual(len(store.maps["readreceiptid_readreceipt"]), 1)
            receipt = json.loads(next(iter(store.maps["readreceiptid_readreceipt"].values())))
            self.assertEqual(receipt["type"], "m.receipt")
            self.assertEqual(receipt["room_id"], ROOM_ID)
            self.assertIn(ALICE.encode() + SEP + ROOM_ID.encode(), store.maps["userroomid_notificationcount"])
            self.assertEqual(len(store.maps["todeviceid_events"]), 1)

            # Registration token, pusher, threepid, appservice.
            self.assertIn(b"regtoken", store.maps["registrationtoken_info"])
            self.assertIn(
                ALICE.encode() + SEP + b"pushkey123", store.maps["senderkey_pusher"]
            )
            self.assertEqual(
                store.maps["pushkey_deviceid"][b"pushkey123"], b"ALICEDEV"
            )
            self.assertEqual(
                store.maps["localpart_email"][b"alice"], b"alice@example.org"
            )
            self.assertIn(b"bridge", store.maps["id_appserviceregistrations"])

            # Verification.
            result = verify_migration(ctx, store, full=True)
            self.assertTrue(result["ok"], result["issues"])
        finally:
            source.close()

    def test_config_generation(self) -> None:
        ctx, store, source = self._run_memory_migration()
        try:
            self.config.raw["global"]["well_known_client_name"] = "https://matrix.example.org"
            self.config.raw["global"]["well_known_server_name"] = f"{SERVER}:8448"
            text = self.config.generate_continuwuity_config(
                self.root / "cw-data", sorted(ctx.admins)
            )
            parsed = tomllib.loads(text)
            self.assertNotIn("server_name", parsed)
            self.assertIn("global", parsed)
            global_config = parsed["global"]
            self.assertEqual(global_config["server_name"], SERVER)
            self.assertTrue(global_config["allow_registration"])
            self.assertTrue(global_config["allow_federation"])
            self.assertEqual(global_config["admins_list"], [ALICE])
            self.assertEqual(global_config["default_room_version"], "10")
            self.assertIn("ed25519:old", global_config["old_verify_keys"])
            self.assertEqual(
                global_config["old_verify_keys"]["ed25519:old"]["expired_ts"],
                1600000000000,
            )
            self.assertFalse(
                global_config["old_verify_keys"]["ed25519:old"]["key"].endswith("=")
            )
            self.assertEqual(
                global_config["well_known"]["client"], "https://matrix.example.org"
            )
            self.assertEqual(
                global_config["well_known"]["server"], f"{SERVER}:8448"
            )
        finally:
            source.close()

    def test_dry_run_cli(self) -> None:
        from matrix_dtc.cli import main

        report_path = self.root / "report.json"
        code = main(
            [
                "--dendrite-config",
                str(self.config_path),
                "--database-path",
                str(self.root / "cw-data"),
                "--dry-run",
                "--report",
                str(report_path),
            ]
        )
        self.assertEqual(code, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])
        self.assertTrue(report["verification"]["ok"])
        self.assertEqual(report["stats"]["rooms"], 2)
        self.assertEqual(report["stats"]["room_events"], 15)
        self.assertEqual(report["stats"]["admin_room_created"], 1)

    def test_jsonl_cli(self) -> None:
        from matrix_dtc.cli import main

        jsonl_path = self.root / "dump.jsonl"
        report_path = self.root / "jsonl-report.json"
        code = main(
            [
                "--dendrite-config",
                str(self.config_path),
                "--database-path",
                str(self.root / "cw-data-jsonl"),
                "--store",
                "jsonl",
                "--jsonl-out",
                str(jsonl_path),
                "--report",
                str(report_path),
            ]
        )
        self.assertEqual(code, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])
        lines = jsonl_path.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines)
        first = json.loads(lines[0])
        self.assertIn("cf", first)
        self.assertIn("key", first)
        self.assertIn("value", first)

    def test_rocksdb_cli(self) -> None:
        try:
            import rocksdict  # noqa: F401
        except ImportError:
            self.skipTest("rocksdict is not installed")

        from matrix_dtc.cli import main
        from matrix_dtc.store import RocksDictStore

        db_path = self.root / "cw-rocks"
        report_path = self.root / "rocks-report.json"
        config_out = self.root / "continuwuity.toml"
        code = main(
            [
                "--dendrite-config",
                str(self.config_path),
                "--database-path",
                str(db_path),
                "--store",
                "rocksdb",
                "--config-out",
                str(config_out),
                "--report",
                str(report_path),
            ]
        )
        self.assertEqual(code, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])
        self.assertTrue((db_path / "CURRENT").exists())
        self.assertTrue((db_path / "media").is_dir())
        store = RocksDictStore(db_path)
        try:
            self.assertEqual(
                int.from_bytes(store.get("global", b"version"), "big"), 22
            )
            self.assertIsNotNone(store.get("eventid_pduid", b"$msg"))
            self.assertIsNotNone(store.get("roomid_shortroomid", ROOM_ID.encode()))
            self.assertTrue(list(store.iter_items("mediaid_file")))
        finally:
            store.close()

    def test_postgres_psql_fallback(self) -> None:
        try:
            import psycopg  # noqa: F401
            self.skipTest("psycopg is installed; psql fallback is not exercised")
        except ImportError:
            pass
        try:
            import psycopg2  # noqa: F401
            self.skipTest("psycopg2 is installed; psql fallback is not exercised")
        except ImportError:
            pass

        import yaml

        fake_bin = self.root / "fakebin"
        fake_bin.mkdir()
        fake_psql = fake_bin / "psql"
        fake_psql.write_text(
            f"""#!{sys.executable}
import json, os, re, sqlite3, sys
from pathlib import Path
from urllib.parse import urlparse

args = sys.argv[1:]
dsn = args[0]
query = args[args.index("-c") + 1]
dbname = urlparse(dsn).path.lstrip("/")
fixture = Path(os.environ["FAKE_PG_ROOT"]) / f"{{dbname}}.db"
conn = sqlite3.connect(str(fixture))
if "information_schema.tables" in query:
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    for (name,) in cur:
        print(name)
else:
    prefix = "SELECT row_to_json(t) FROM ("
    if not query.startswith(prefix) or not query.endswith(") t"):
        print("unsupported query", file=sys.stderr)
        sys.exit(2)
    inner = query[len(prefix):-3]
    cur = conn.execute(inner)
    cols = [d[0] for d in cur.description]
    for row in cur:
        print(json.dumps(
            dict(zip(cols, row)),
            default=lambda o: o.hex() if isinstance(o, (bytes, bytearray)) else str(o),
        ))
conn.close()
""",
            encoding="utf-8",
        )
        fake_psql.chmod(0o755)

        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        raw["room_server"]["database"]["connection_string"] = "postgresql://u@localhost/roomserver"
        raw["user_api"]["account_database"]["connection_string"] = "postgresql://u@localhost/userapi_accounts"
        raw["key_server"]["database"]["connection_string"] = "postgresql://u@localhost/keyserver"
        raw["media_api"]["database"]["connection_string"] = "postgresql://u@localhost/mediaapi"
        raw["sync_api"]["database"]["connection_string"] = "postgresql://u@localhost/syncapi"
        pg_config = self.root / "dendrite-pg.yaml"
        pg_config.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

        from matrix_dtc.cli import main

        report_path = self.root / "pg-report.json"
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{fake_bin}{os.pathsep}{old_path}"
        os.environ["FAKE_PG_ROOT"] = str(self.root)
        try:
            code = main(
                [
                    "--dendrite-config",
                    str(pg_config),
                    "--database-path",
                    str(self.root / "cw-pg"),
                    "--dry-run",
                    "--report",
                    str(report_path),
                ]
            )
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("FAKE_PG_ROOT", None)
        self.assertEqual(code, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"], report["verification"]["issues"])
        self.assertEqual(report["stats"]["rooms"], 2)
        self.assertEqual(report["stats"]["room_events"], 15)
        self.assertEqual(report["stats"]["device_keys"], 1)

    def test_content_disposition_for_upload(self) -> None:
        from matrix_dtc.migrate_media import (
            content_disposition_for_upload,
        )

        self.assertEqual(
            content_disposition_for_upload("image/png", "image.png"),
            "inline; filename*=utf-8''image.png",
        )
        self.assertEqual(
            content_disposition_for_upload("application/pdf", "report%20final.pdf"),
            "attachment; filename*=utf-8''report%20final.pdf",
        )
        self.assertEqual(
            content_disposition_for_upload("text/plain", "caf%C3%A9.txt"),
            "inline; filename*=utf-8''caf%C3%A9.txt",
        )
        self.assertEqual(
            content_disposition_for_upload("image/png", "a/b\\c.png"),
            "inline; filename*=utf-8''a%2Fb%5Cc.png",
        )
        self.assertEqual(
            content_disposition_for_upload("application/octet-stream", None),
            "attachment",
        )

    def test_verbose_cli(self) -> None:
        from matrix_dtc.cli import main

        report_path = self.root / "verbose-report.json"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "--dendrite-config",
                    str(self.config_path),
                    "--database-path",
                    str(self.root / "cw-verbose"),
                    "--dry-run",
                    "--report",
                    str(report_path),
                    "-v",
                ]
            )
        self.assertEqual(code, 0)
        text = output.getvalue()
        self.assertIn("[verbose", text)
        self.assertIn("stage start: users", text)
        self.assertIn("stage done: users", text)
        self.assertIn("room !room:example.org:", text)
        self.assertIn("media 1: mxc://example.org/mediaabc", text)
        self.assertIn("verify database_version: OK", text)
        self.assertIn("stage done: verification", text)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])

    def test_push_rules_normalizer(self) -> None:
        from matrix_dtc.push_rules import (
            normalize_push_rules_content,
            validate_push_rules_content,
        )

        event = _legacy_push_rules_event()
        original = event["content"]
        normalized, changes = normalize_push_rules_content(original, ALICE)
        self.assertTrue(changes)
        self.assertTrue(validate_push_rules_content(original))
        self.assertEqual(validate_push_rules_content(normalized), [])

        ruleset = normalized["global"]
        self.assertEqual(
            ruleset["override"][0]["conditions"][0]["pattern"], ""
        )
        self.assertEqual(ruleset["content"][0]["pattern"], "alice")
        self.assertNotIn("conditions", ruleset["content"][0])
        # The input must not be mutated in place.
        self.assertNotIn("pattern", original["global"]["content"][0])

        custom = {
            "global": {
                "content": [
                    {
                        "rule_id": "custom_rule",
                        "default": False,
                        "enabled": True,
                        "actions": ["notify"],
                    }
                ]
            }
        }
        custom_normalized, _ = normalize_push_rules_content(custom, ALICE)
        self.assertEqual(custom_normalized["global"]["content"][0]["pattern"], "")
        self.assertEqual(validate_push_rules_content(custom_normalized), [])
        self.assertTrue(validate_push_rules_content(["not", "an", "object"]))

if __name__ == "__main__":
    unittest.main()
