"""Global keys, signing keypair and migration markers."""

from __future__ import annotations

from .config import ed25519_pkcs8_der_v1
from .context import MigrationContext
from .encoding import SEP, b, u64


DATABASE_VERSION = 22

# All names from src/service/migrations.rs. Marking these as already applied
# prevents continuwuity from running historical migrations against data that
# was written directly in the current format.
MIGRATION_MARKERS = [
    "fix_push_rule_names",
    "fix_server_default_push_rules",
    "feat_sha256_media",
    "fix_bad_double_separator_in_state_cache",
    "retroactively_fix_bad_data_from_roomuserid_joined",
    "fix_referencedevents_missing_sep",
    "fix_readreceiptid_readreceipt_duplicates",
    "fix_corrupt_msc4133_fields",
    "populate_userroomid_leftstate_table",
    "fix_local_invite_state",
    "split_userid_password",
    "drop_roomsynctoken_shortstatehash",
    "unembed_unsigned_info",
    "drop_server_signingkeys",
    "fix_oauth_scope_names",
    "remove_unknown_extremities",
    "consistency_check_extremity_tracker",
    "remove_replaced_account_data",
    "populate_roomts_pduid",
    "index_relation_types",
    "purge_stored_aggregations",
]


def initialize_global(ctx: MigrationContext, signing_key_id: str, seed: bytes) -> None:
    if not signing_key_id.startswith("ed25519:"):
        raise ValueError(f"invalid signing key id: {signing_key_id!r}")
    version = signing_key_id.split(":", 1)[1]
    der = ed25519_pkcs8_der_v1(seed)
    ctx.put("global", b"keypair", b(version) + SEP + der)
    ctx.put("global", b"version", u64(DATABASE_VERSION))
    for marker in MIGRATION_MARKERS:
        ctx.put("global", b(marker), b"")
    ctx.detail(
        f"global initialized: keypair=ed25519:{version}, "
        f"database_version={DATABASE_VERSION}, migration_markers={len(MIGRATION_MARKERS)}"
    )


def finalize_global(ctx: MigrationContext) -> None:
    ctx.put("global", b"c", u64(ctx.counter.value))
    ctx.put("global", b"version", u64(DATABASE_VERSION))
    ctx.detail(f"global finalized: counter={ctx.counter.value}, version={DATABASE_VERSION}")
