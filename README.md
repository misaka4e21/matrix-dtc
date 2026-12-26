# matrix-dtc

A custom migration tool for transitioning from Dendrite to Continuwuity. It primarily targets Dendrite’s PostgreSQL database while maintaining compatibility with Dendrite’s default SQLite deployments. The tool generates the RocksDB column family data required by Continuwuity, along with the necessary media directory and a reference TOML configuration file.

> This is a custom migration tool and is not an officially supported migration path for Continuwuity. Before proceeding, ensure you have a complete backup of your Dendrite database, media directory, and signing keys. It is highly recommended to perform a test run in a staging environment first.

## Prerequisites

- Python 3.10+
- `rocksdict` (required for writing to the Continuwuity RocksDB)
- `PyYAML`
- `cryptography` (required for signing events when automatically creating an administrator room, and for parsing legacy Ed25519 private keys)
- For reading from PostgreSQL, the tool prioritizes `psycopg` or `psycopg2`. If neither is installed, it will fall back to the system's native `psql` command-line tool. DSN strings (e.g., `host=... dbname=...`) are also supported.

Install dependencies:

python3 -m pip install -r requirements.txt

RocksDB column family read/write operations have been verified using `rocksdict` 0.3.29. If your package repository only provides 0.3.x versions, you may use 0.3.29 or any version that satisfies the requirement `>=0.3.29,<0.4.0` as specified in `requirements.txt`.

## Preparation

1. Stop both the Dendrite instance and the target Continuwuity instance.
2. Back up your entire Dendrite database, `matrix_key.pem`, legacy signing keys, and media files.
3. Prepare a fresh, empty data directory for Continuwuity. By default, the tool will refuse to write to a non-empty directory unless the `--force` flag is explicitly provided.
4. Ensure that the `server_name` in Continuwuity matches that of your Dendrite instance. Federated identity is determined by both the server name and the signing keys.
5. Ensure that the directory specified by `--database-path` (and its `media/` subdirectory) is readable and writable by the system user running Continuwuity. ## Usage

Perform a read-only dry run first to transform all data in memory and execute a full validation:

python3 run_migration.py \
--dendrite-config /etc/dendrite/dendrite.yaml \
--dendrite-workdir /var/lib/dendrite \
--database-path /var/lib/continuwuity \
--dry-run \
--report /tmp/migration-plan.json

Once the report has been verified, execute the actual migration and generate the configuration:

python3 run_migration.py \
--dendrite-config /etc/dendrite/dendrite.yaml \
--dendrite-workdir /var/lib/dendrite \
--database-path /var/lib/continuwuity \
--config-out /etc/continuwuity/continuwuity.toml \
--report /var/lib/continuwuity/migration-report.json

Common Parameters:

| Parameter | Description |
| --- | --- |
| --dendrite-config | Path to the Dendrite `dendrite.yaml` file |
| --dendrite-workdir | Working directory for the Dendrite process (used for resolving relative paths); defaults to the directory containing the configuration file |
| --database-path | Path to the Continuwuity RocksDB data directory (media files will be written to the `media/` subdirectory) |
| --config-out | Path where the generated Continuwuity TOML configuration will be saved |
| --store | Storage backend: `rocksdb` (default), `memory`, or `jsonl` |
| --jsonl-out | Output file path when using `--store jsonl` |
| --dry-run | Uses in-memory storage; does not write to RocksDB, media files, or configuration files |
| --force | Allows writing to a non-empty directory or an existing RocksDB directory |
| --skip-media / --skip-e2ee / --skip-sync | Skips the corresponding module |
| --full-verify | Validates every single PDU, rather than just a sample of 500 |
| --report | Outputs a JSON report | ...formatted migration report |
| -v / --verbose | Displays detailed progress: duration of each phase and incremental statistics, per-room statistics, per-media-file details, and verification results for individual items |

## Database Source Parsing

The tool parses database connection strings according to Dendrite’s configuration rules:

- If `global.database.connection_string` is non-empty, all components share this PostgreSQL DSN.
- Otherwise, the tool reads the following configurations individually: `room_server.database`, `user_api.account_database`, `key_server.database`, `media_api.database`, and `sync_api.database`.
- PostgreSQL connection strings may be in `postgresql://...` or `postgres://...` format, or provided as `libpq`-style keyword-based DSNs.
- SQLite connection strings (e.g., `file:roomserver.db`)—as found in default Dendrite configurations—are also supported. Relative paths for SQLite files are resolved based on the `--dendrite-workdir` argument.

Relative paths for `server_name`, private key locations, and the media `base_path` are likewise resolved based on the `--dendrite-workdir` argument. ## Migrated Content

| Module | Content |
| --- | --- |
| Accounts | Local accounts, deactivation flags, display names, avatars, and the administrator list (written to `admins_list` in the generated configuration) |
| Devices & Sessions | Device metadata, access tokens (with reverse indices), and device list versions |
| Account Data | Global and room-specific account data; normalizes legacy Dendrite `m.push_rules` entries missing `pattern` fields |
| Push | Pushers and the mapping of `pushkey` to devices |
| 3PID | Bidirectional mapping between email addresses and localparts |
| Registration | Registration tokens |
| Appservice | Registration configurations (from `app_service_api.config_files`) and associated sender accounts |
| E2EE | Device keys, one-time keys, fallback keys, cross-signing keys (including signature merging), key backups, and key change streams |
| Rooms | Room ID mappings, PDU events, timeline counts, timestamp indices, and forward extremities |
| State | "Pre-event" state for each event, current room state, state hash mappings, and state diff chains |
| Membership | Caches for join/invite/knock/leave/ban statuses, stripped state for invitations, lists of users who have joined, and sets of servers |
| Relationships | `m.relates_to` indices (`tofrom_relation`) and thread participant caches (`threadid_userids`) |
| Aliases & Directory | Local room aliases and the public room directory |
| Admin Room | Automatic creation of `#admins:<server_name>`, with the server user `@conduit` added and granted maximum privileges |
| Sync Helpers | Read receipts, unread counts, to-device messages, and sync filters |
| Media | Media metadata, MXC mappings, `upload_name`/`Content-Disposition` data, and file copies stored in `<database_path>/media/` |

Signing keys are written to the `global keypair` entry in RocksDB, formatted as:
`<version>\xFF<PKCS#8 DER>` Old verification keys should be added to the `[old_verify_keys]` section of the generated configuration.

## Limitations Requiring Manual Intervention

### 1. Password Migration Not Possible

Dendrite stores password hashes using bcrypt, whereas Continuwuity only supports argon2 PHC-formatted strings. It is impossible to convert between these formats without having access to the plaintext passwords. Consequently, all local users will be created as "shadow accounts" in Continuwuity:

- Migrated access tokens remain valid, allowing existing client sessions to continue functioning.
- Users cannot log in again using their old passwords.
- Administrators must set new passwords for users via the Continuwuity management console (using the command `users reset-password <username>`) before those users can log in again.

### 2. Administrator Room

Upon completion of the migration, the tool will automatically create an administrator room, `#admins:<server_name>`, using room version 10. This room will contain the following state events: `m.room.create`, a join membership event for `@conduit`, `power_levels`, `join_rules`, `history_visibility`, `guest_access`, `name`, `topic`, and `canonical_alias`. The server user `@conduit` is granted the highest privilege level. All events in this room are hashed, signed, and assigned event IDs using the migrated server signing keys.

If a local alias `#admins:<server_name>` already exists in Dendrite, the tool will preserve the existing alias and skip the creation of a new room, while issuing a warning in the migration report. Other administrators identified during the migration will retain their administrative status via the generated `admins_list`.

### 3. Other Non-Migrated Items

- **Sync Tokens**: These are incompatible. Dendrite clients must discard their old sync tokens and perform a full, fresh synchronization.
- **Soft-failed Events**: Since Dendrite does not persist "soft-fail" flags in its database, such events are migrated as standard, valid events.
- **Media Thumbnails**: Thumbnails cached by Dendrite are not migrated; Continuwuity will regenerate them as needed. - **Upload filenames**: Dendrite’s `upload_name` is first URL-decoded, then written to the `Content-Disposition` metadata key in Continuwuity using the `filename*=utf-8''...` format (as per RFC 8187). Upon download, Continuwuity will recalculate the `inline`/`attachment` type and sanitize the filename in accordance with MSC2702.
- **Presence, typing, URL previews, remote server signing key caches, and offline notification history**: These are not migrated; they will either be rebuilt on demand or remain empty.
- **Dendrite `roomserver_user_room_keys` (related to pseudo-IDs)**: Not migrated.
- **Appservice network publication entries and Dendrite’s notification history table**: Not migrated.
- **Appservice puppet accounts**: Registered appservice configurations and sender accounts will be migrated; virtual puppet accounts can be recreated after startup using appservice management commands (e.g., `ensure-puppets-active`).

## Validation

Upon completion of the migration (as well as during a `--dry-run`), the tool performs the following checks. Any failure will result in a non-zero exit code:

- Global version, global `c`, signing keys, and all migration flags.
- The number of entries in key column families matches the migration statistics.
- All state hashes can be traced back via the `parent` field in `shortstatehash_statediff`.
- The state chain is reconstructed, and the SHA-256 hash matches the `statehash_shortstatehash` key.
- Both the `shorteventid_shortstatehash` references for events and the references to the current room state point to valid state snapshots.
- PDU JSON structures are intact (default sampling of 500 entries; use `--full-verify` for a comprehensive check).
- Media metadata keys are correctly formatted, and the corresponding files exist in the target `media/` directory.

## Recommended Post-Startup Checks

1. Review the generated `continuwuity.toml`, paying particular attention to `database_path`, `allow_registration`, `allow_federation`, `admins_list`, `old_verify_keys`, and the reverse proxy/listening configuration.
2. Start Continuwuity and verify that the logs contain no errors related to database versions or media integrity.
3. Log in to a migrated client using an existing access token; verify the room list, message history, read markers, and the list of E2EE devices.
4. Have an administrator reset a user's password to verify the password-based login flow.
5. Perform additional tests for federation (sending/receiving) and media uploads/downloads.

## Development and Testing

Testing utilizes a mock Dendrite deployment—containing users, devices, E2EE data, rooms, state, media, receipts, and to-device messages—to cover the complete migration and verification logic:

python3 -m unittest discover -s tests -v

Key modules:

- `matrix_dtc/encoding.py`: Custom serialization rules for the Continuwuity database.
- `matrix_dtc/db.py`: Reading from PostgreSQL (preferred) or SQLite.
- `matrix_dtc/config.py`: Loading Dendrite configurations and generating the Continuwuity TOML file.
- `matrix_dtc/migrate_*.py`: Individual migration modules.
- `matrix_dtc/verify.py`: Post-migration consistency verification.
- `matrix_dtc/push_rules.py`: Compatibility normalization and validation for `m.push_rules`.
