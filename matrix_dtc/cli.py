"""Command line entrypoint for dendrite2continuwuity."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .config import DendriteConfig
from .context import MigrationContext
from .counter import Counter
from .db import DendriteSource
from .encoding import u64
from .migrate_admin_room import migrate_admin_room
from .migrate_e2ee import migrate_e2ee
from .migrate_global import finalize_global, initialize_global
from .migrate_media import migrate_media
from .migrate_rooms import migrate_rooms
from .migrate_sync import migrate_sync
from .migrate_users import migrate_users
from .store import JsonlStore, MemoryStore, RocksDictStore
from .verify import verify_migration


def _log(message: str) -> None:
    print(f"[dtc] {message}", flush=True)


def _redact_dsn(dsn: str) -> str:
    dsn = dsn.strip()
    if "://" in dsn:
        try:
            parts = urlsplit(dsn)
            host = parts.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parts.port}" if parts.port else ""
            userinfo = f"{parts.username}:***@" if parts.username else ""
            return urlunsplit(
                (parts.scheme, f"{userinfo}{host}{port}", parts.path, parts.query, parts.fragment)
            )
        except ValueError:
            pass
    return re.sub(r"(?i)(password\s*=\s*)(\S+)", r"\1***", dsn)


def _run_stage(ctx: MigrationContext, name: str, action) -> None:
    before = dict(ctx.stats)
    started = time.monotonic()
    ctx.detail(f"stage start: {name}")
    action()
    elapsed = time.monotonic() - started
    delta = {
        key: ctx.stats.get(key, 0) - before.get(key, 0)
        for key in set(before) | set(ctx.stats)
    }
    delta_text = ", ".join(
        f"{key}={value}" for key, value in sorted(delta.items()) if value
    )
    suffix = f" [{delta_text}]" if delta_text else ""
    ctx.detail(f"stage done: {name} ({elapsed:.2f}s){suffix}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dendrite2continuwuity",
        description="Migrate a Dendrite deployment (PostgreSQL, SQLite fallback) "
        "into a continuwuity RocksDB database.",
    )
    parser.add_argument(
        "--dendrite-config",
        required=True,
        type=Path,
        help="Path to Dendrite's dendrite.yaml",
    )
    parser.add_argument(
        "--dendrite-workdir",
        type=Path,
        default=None,
        help="Working directory Dendrite is run from, used to resolve relative paths "
        "(default: directory containing dendrite.yaml)",
    )
    parser.add_argument(
        "--database-path",
        required=True,
        type=Path,
        help="Target continuwuity database directory",
    )
    parser.add_argument(
        "--config-out",
        type=Path,
        default=None,
        help="Where to write the generated continuwuity TOML config",
    )
    parser.add_argument(
        "--store",
        choices=("rocksdb", "memory", "jsonl"),
        default="rocksdb",
        help="Output backend (memory is implied by --dry-run)",
    )
    parser.add_argument(
        "--jsonl-out",
        type=Path,
        default=None,
        help="JSONL output path when --store jsonl",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Read Dendrite and run all conversions in memory without writing RocksDB, "
        "media files or config",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow writing into a non-empty / existing database directory",
    )
    parser.add_argument("--skip-media", action="store_true")
    parser.add_argument("--skip-e2ee", action="store_true")
    parser.add_argument("--skip-sync", action="store_true")
    parser.add_argument(
        "--full-verify",
        action="store_true",
        help="Check every PDU instead of a sample of 500",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Write the migration report as JSON to this path",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show detailed progress for stages, rooms, media and verification checks",
    )
    return parser


def _prepare_store(args: argparse.Namespace):
    target: Path = args.database_path.expanduser()
    if args.dry_run:
        return MemoryStore()
    if args.store == "memory":
        return MemoryStore()
    if args.store == "jsonl":
        if args.jsonl_out is None:
            raise SystemExit("--jsonl-out is required with --store jsonl")
        if args.jsonl_out.exists() and not args.force:
            raise SystemExit(f"{args.jsonl_out} exists; pass --force to overwrite")
        args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        return JsonlStore(args.jsonl_out)

    if target.exists():
        has_current = (target / "CURRENT").exists()
        has_entries = any(target.iterdir()) if target.is_dir() else True
        if has_entries and not args.force:
            raise SystemExit(
                f"target database directory {target} is not empty; "
                "pass --force to write into it anyway"
            )
        if has_current and not args.force:
            raise SystemExit(
                f"{target} already contains a RocksDB database; pass --force to merge"
            )
    return RocksDictStore(target)


def run(args: argparse.Namespace) -> int:
    started = time.time()
    config = DendriteConfig.load(
        args.dendrite_config,
        args.dendrite_workdir,
    )
    _log(f"loaded Dendrite config {config.path} (server_name={config.server_name})")

    signing_key_id, signing_seed = config.signing_key
    _log(f"loaded signing key {signing_key_id}")

    source = DendriteSource(config.component_dsns(), config.workdir)
    # Touch the primary databases early to surface connection/path errors.
    for component in ("roomserver", "userapi"):
        db = source.db(component)
        _log(f"{component}: {len(db.tables())} tables")

    database_path = args.database_path.expanduser().resolve()
    store = _prepare_store(args)
    dry_run = bool(args.dry_run)

    existing_counter = 0
    if not isinstance(store, JsonlStore):
        raw_counter = store.get("global", b"c")
        if raw_counter and len(raw_counter) == 8:
            existing_counter = int.from_bytes(raw_counter, "big")

    ctx = MigrationContext(
        config=config,
        source=source,
        store=store,
        counter=Counter(existing_counter),
        database_path=database_path,
        dry_run=dry_run,
        verbose=bool(args.verbose),
    )
    ctx.warnings.extend(config.warnings)
    ctx.detail(f"Dendrite config: {config.path}")
    ctx.detail(f"Dendrite workdir: {config.workdir}")
    ctx.detail(f"server_name: {config.server_name}")
    ctx.detail(f"signing key: {signing_key_id}")
    if hasattr(store, "_path"):
        ctx.detail(f"store: {type(store).__name__} -> {getattr(store, '_path')}")
    else:
        ctx.detail(f"store: {type(store).__name__}")
    ctx.detail(
        f"target database path: {database_path} (dry_run={dry_run}, "
        f"existing_counter={existing_counter})"
    )
    for component, dsn in sorted(config.component_dsns().items()):
        ctx.detail(f"source {component}: {_redact_dsn(dsn)}")
    if args.skip_e2ee:
        ctx.detail("E2EE migration will be skipped (--skip-e2ee)")
    if args.skip_media:
        ctx.detail("media migration will be skipped (--skip-media)")
    if args.skip_sync:
        ctx.detail("sync auxiliary migration will be skipped (--skip-sync)")

    try:
        _run_stage(
            ctx,
            "global initialization",
            lambda: initialize_global(ctx, signing_key_id, signing_seed),
        )
        _log("migrating users, devices, account data and pushers...")
        _run_stage(ctx, "users", lambda: migrate_users(ctx))
        if not args.skip_e2ee:
            _log("migrating E2EE keys and key backups...")
            _run_stage(ctx, "e2ee", lambda: migrate_e2ee(ctx))
        _log("migrating rooms, events, state and memberships...")
        _run_stage(ctx, "rooms", lambda: migrate_rooms(ctx))
        _log("creating admin room...")
        _run_stage(ctx, "admin room", lambda: migrate_admin_room(ctx))
        if not args.skip_media:
            _log("migrating media...")
            _run_stage(ctx, "media", lambda: migrate_media(ctx))
        if not args.skip_sync:
            _log("migrating receipts, notifications and to-device messages...")
            _run_stage(ctx, "sync auxiliary", lambda: migrate_sync(ctx))
        _run_stage(ctx, "global finalization", lambda: finalize_global(ctx))
        if ctx.stats.get("accounts_with_unusable_bcrypt_password"):
            ctx.warn(
                f"{ctx.stats['accounts_with_unusable_bcrypt_password']} local account(s) "
                "had bcrypt password hashes which continuwuity cannot verify. They were "
                "created as shadow accounts; existing access tokens still work, and an "
                "admin must reset their passwords."
            )
        for stat_key in (
            "events_missing_json",
            "events_invalid_json",
            "events_missing_hashes",
            "state_events_missing_shorteventid",
            "state_snapshots_rebuilt_from_replay",
        ):
            if ctx.stats.get(stat_key):
                ctx.warn(f"{stat_key}: {ctx.stats[stat_key]}")
        if ctx.stats.get("media_thumbnails_skipped"):
            ctx.warn(
                f"{ctx.stats['media_thumbnails_skipped']} cached media thumbnail(s) were "
                "not migrated; continuwuity will regenerate them on demand."
            )
        _log("running verification...")
        verification_holder: dict[str, object] = {}
        _run_stage(
            ctx,
            "verification",
            lambda: verification_holder.setdefault(
                "result", verify_migration(ctx, store, full=args.full_verify)
            ),
        )
        verification = verification_holder["result"]

        config_written = None
        if args.config_out is not None and not dry_run:
            config_out = args.config_out.expanduser().resolve()
            config_out.parent.mkdir(parents=True, exist_ok=True)
            config_out.write_text(
                config.generate_continuwuity_config(database_path, sorted(ctx.admins)),
                encoding="utf-8",
            )
            config_written = str(config_out)
            ctx.detail(f"wrote Continuwuity config: {config_out}")

        report = {
            "ok": verification["ok"],
            "elapsed_seconds": round(time.time() - started, 2),
            "server_name": config.server_name,
            "signing_key_id": signing_key_id,
            "database_path": str(database_path),
            "config_out": config_written,
            "stats": dict(sorted(ctx.stats.items())),
            "warnings": ctx.warnings,
            "verification": verification,
        }
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            ctx.detail(f"wrote migration report: {args.report}")

        _log(
            "done: "
            + ", ".join(f"{key}={value}" for key, value in sorted(ctx.stats.items()))
        )
        if ctx.warnings:
            _log(f"{len(ctx.warnings)} warning(s):")
            for warning in ctx.warnings:
                print(f"  - {warning}")
        if not verification["ok"]:
            _log("verification FAILED:")
            for issue in verification["issues"]:
                print(f"  - {issue}")
            return 1
        _log("verification passed")
        return 0
    finally:
        store.close()
        source.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except Exception as exc:
        print(f"[dendrite2continuwuity] error: {exc}", file=sys.stderr)
        return 2
