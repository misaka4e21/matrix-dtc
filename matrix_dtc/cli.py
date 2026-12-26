"""Command line entrypoint for dendrite2continuwuity."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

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
    print(f"[dendrite2continuwuity] {message}", flush=True)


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
    )
    ctx.warnings.extend(config.warnings)

    try:
        initialize_global(ctx, signing_key_id, signing_seed)
        _log("migrating users, devices, account data and pushers...")
        migrate_users(ctx)
        if not args.skip_e2ee:
            _log("migrating E2EE keys and key backups...")
            migrate_e2ee(ctx)
        _log("migrating rooms, events, state and memberships...")
        migrate_rooms(ctx)
        _log("creating admin room...")
        migrate_admin_room(ctx)
        if not args.skip_media:
            _log("migrating media...")
            migrate_media(ctx)
        if not args.skip_sync:
            _log("migrating receipts, notifications and to-device messages...")
            migrate_sync(ctx)
        finalize_global(ctx)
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
        verification = verify_migration(ctx, store, full=args.full_verify)

        config_written = None
        if args.config_out is not None and not dry_run:
            config_out = args.config_out.expanduser().resolve()
            config_out.parent.mkdir(parents=True, exist_ok=True)
            config_out.write_text(
                config.generate_continuwuity_config(database_path, sorted(ctx.admins)),
                encoding="utf-8",
            )
            config_written = str(config_out)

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
