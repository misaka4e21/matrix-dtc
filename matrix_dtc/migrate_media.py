"""Migrate media metadata and files from Dendrite to continuwuity."""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
from pathlib import Path
from urllib.parse import quote, unquote

from .context import MigrationContext
from .encoding import SEP, b, u32

# Keep in sync with ALLOWED_INLINE_CONTENT_TYPES in
# continuwuity/src/core/utils/content_disposition.rs.
ALLOWED_INLINE_CONTENT_TYPES = {
    "application/json",
    "application/ld+json",
    "audio/aac",
    "audio/flac",
    "audio/mp4",
    "audio/mpeg",
    "audio/ogg",
    "audio/wav",
    "audio/wave",
    "audio/webm",
    "audio/x-flac",
    "audio/x-pn-wav",
    "audio/x-wav",
    "image/apng",
    "image/avif",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/webp",
    "text/css",
    "text/csv",
    "text/plain",
    "video/mp4",
    "video/ogg",
    "video/quicktime",
    "video/webm",
}


def content_disposition_type(content_type: str | None) -> str:
    if not content_type:
        return "attachment"
    media_type = str(content_type).split(";", 1)[0].strip().lower()
    if media_type in ALLOWED_INLINE_CONTENT_TYPES:
        return "inline"
    return "attachment"


def content_disposition_for_upload(
    content_type: str | None,
    upload_name: str | None,
) -> str:
    """Build a Content-Disposition value compatible with Ruma's parser.

    Dendrite stores upload_name path-escaped. Continuwuity stores the parsed
    ContentDisposition string in the media metadata key and uses its filename
    when serving the file, so encoding the unescaped name as RFC 8187
    filename*=utf-8''... preserves it exactly (including non-ASCII names).
    """
    dtype = content_disposition_type(content_type)
    if upload_name:
        filename = unquote(str(upload_name))
        if filename:
            attr_chars = "!#$&+-.^_" + chr(96) + "|~"
            encoded = quote(filename, safe=attr_chars, encoding="utf-8", errors="strict")
            return f"{dtype}; filename*=utf-8''{encoded}"
    return dtype


def _media_metadata_key(
    mxc: str,
    content_disposition: str,
    content_type: str,
) -> bytes:
    # (mxc, [0, 0], content_disposition, content_type)
    # serde serializes options as empty records and tuples with 0xFF separators.
    return (
        b(mxc)
        + SEP
        + u32(0)
        + u32(0)
        + SEP
        + b(content_disposition)
        + SEP
        + b(content_type)
    )


def _media_file_name(metadata_key: bytes) -> str:
    digest = hashlib.sha256(metadata_key).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def migrate_media(ctx: MigrationContext) -> None:
    db = ctx.source.try_db("mediaapi")
    if db is None:
        ctx.warn("mediaapi database unavailable; no media migrated")
        return
    if not db.has_table("mediaapi_media_repository"):
        ctx.warn("mediaapi_media_repository table not found; no media migrated")
        return

    source_base = ctx.config.media_base_path
    target_dir = ctx.database_path / "media"
    if not ctx.dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)
    ctx.detail(f"media source: {source_base}")
    ctx.detail(f"media target: {target_dir} (dry_run={ctx.dry_run})")

    processed = 0
    copied = 0
    for row in db.iter_rows("mediaapi_media_repository"):
        processed += 1
        media_id = row.get("media_id")
        origin = row.get("media_origin")
        base64hash = row.get("base64hash")
        if not media_id or not origin:
            continue
        if not base64hash or len(str(base64hash)) < 3:
            ctx.warn(f"media {origin}/{media_id} has invalid base64hash; skipped")
            ctx.count("media_skipped")
            continue
        base64hash = str(base64hash)
        source_path = (
            source_base
            / base64hash[0]
            / base64hash[1]
            / base64hash[2:]
            / "file"
        )
        if not source_path.is_file():
            ctx.warn(f"media file missing for {origin}/{media_id}: {source_path}")
            ctx.count("media_missing_files")
            continue

        content_type = str(row.get("content_type") or "application/octet-stream")
        mxc = f"mxc://{origin}/{media_id}"
        upload_name = row.get("upload_name")
        disposition = content_disposition_for_upload(content_type, upload_name)
        metadata_key = _media_metadata_key(mxc, disposition, content_type)
        ctx.put("mediaid_file", metadata_key, b"")

        target_path = target_dir / _media_file_name(metadata_key)
        if not ctx.dry_run:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source_path, target_path)
            creation_ts = row.get("creation_ts")
            if creation_ts:
                try:
                    seconds = int(creation_ts) / 1000.0
                    os.utime(target_path, (seconds, seconds))
                except (OSError, TypeError, ValueError):
                    pass
        copied += 1
        ctx.detail(
            f"media {copied}: {mxc} content_type={content_type} "
            f"disposition={disposition!r} source={source_path} -> {target_path.name}"
        )

        user_id = row.get("user_id")
        if user_id:
            ctx.put(
                "mediaid_user",
                b(mxc) + SEP + b(str(user_id)),
                b(str(user_id)),
            )
        ctx.count("media_files")

    if db.has_table("mediaapi_thumbnail"):
        for _ in db.iter_rows("mediaapi_thumbnail"):
            ctx.count("media_thumbnails_skipped")
    ctx.detail(
        f"media: rows={processed}, migrated={copied}, "
        f"skipped={ctx.stats.get('media_skipped', 0)}, "
        f"missing={ctx.stats.get('media_missing_files', 0)}, "
        f"thumbnails_skipped={ctx.stats.get('media_thumbnails_skipped', 0)}"
    )
