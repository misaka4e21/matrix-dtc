"""Dendrite configuration loading and Continuwuity config generation."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .db import resolve_path


class ConfigError(RuntimeError):
    pass


def _duration_to_seconds(value: str | int | None, default: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    units = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600}
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)", text)
    if not match:
        return default
    return int(float(match.group(1)) * units[match.group(2)])


def read_matrix_key_pem(path: Path) -> tuple[str, bytes]:
    """Read a Dendrite MATRIX PRIVATE KEY PEM file.

    Returns (key_id, 32-byte ed25519 seed).
    """
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.DOTALL
    )
    match = pattern.search(text)
    if not match:
        raise ConfigError(f"no PEM block found in {path}")
    block_type = match.group(1)
    body = match.group(2)
    if block_type != "MATRIX PRIVATE KEY":
        raise ConfigError(
            f"unexpected PEM block {block_type!r} in {path}; expected MATRIX PRIVATE KEY"
        )
    headers: dict[str, str] = {}
    payload_lines: list[str] = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        if ":" in line and not payload_lines:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
        else:
            payload_lines.append(line)
    key_id = headers.get("Key-ID", "")
    if not key_id:
        raise ConfigError(f"missing Key-ID header in {path}")
    if not key_id.startswith("ed25519:"):
        raise ConfigError(f"invalid Key-ID {key_id!r} in {path}")
    raw = base64.b64decode("".join(payload_lines))
    if len(raw) < 32:
        raise ConfigError(f"private key in {path} is too short ({len(raw)} bytes)")
    # Dendrite uses ed25519.GenerateKey(bytes.NewReader(keyBlock.Bytes)), which
    # consumes the first 32 bytes as the seed.
    return key_id, raw[:32]


def ed25519_public_from_seed(seed: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.from_private_bytes(seed)
        raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return bytes(raw)
    except ImportError as exc:
        raise ConfigError(
            "cryptography is required to derive public keys from old private signing keys"
        ) from exc


def ed25519_pkcs8_der_v1(seed: bytes) -> bytes:
    """Build a PKCS#8 v1 DER document for an ed25519 seed.

    ruma's Ed25519KeyPair::from_der accepts PKCS#8 v1/v2. The v1 structure is
    tiny enough to build without a crypto dependency.
    """
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    return bytes.fromhex("302e020100300506032b657004220420") + seed


def _b64_nopad(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64_decode_loose(value: str) -> bytes:
    value = value.strip()
    padding = (-len(value)) % 4
    return base64.b64decode(value + "=" * padding)


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"unsupported TOML value: {value!r}")


@dataclass
class DendriteConfig:
    path: Path
    workdir: Path
    raw: dict[str, Any]
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path, workdir: Path | None = None) -> "DendriteConfig":
        path = path.expanduser().resolve()
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ConfigError(f"invalid Dendrite config in {path}")
        if workdir is None:
            workdir = path.parent
        workdir = workdir.expanduser().resolve()
        return cls(path=path, workdir=workdir, raw=data)

    def section(self, name: str) -> dict[str, Any]:
        value = self.raw.get(name)
        return value if isinstance(value, dict) else {}

    @property
    def server_name(self) -> str:
        value = self.section("global").get("server_name", "")
        if not value:
            raise ConfigError("global.server_name is not configured")
        return str(value)

    @property
    def global_config(self) -> dict[str, Any]:
        return self.section("global")

    @property
    def private_key_path(self) -> Path:
        value = self.global_config.get("private_key", "matrix_key.pem")
        return resolve_path(str(value), self.workdir)

    @property
    def signing_key(self) -> tuple[str, bytes]:
        return read_matrix_key_pem(self.private_key_path)

    def component_dsns(self) -> dict[str, str]:
        global_db = self.global_config.get("database") or {}
        global_dsn = str(global_db.get("connection_string") or "").strip()
        if global_dsn:
            return {
                name: global_dsn
                for name in ("roomserver", "userapi", "keyserver", "mediaapi", "syncapi", "federationapi")
            }

        return {
            "roomserver": self._dsn("room_server", "database", "file:roomserver.db"),
            "userapi": self._dsn("user_api", "account_database", "file:userapi_accounts.db"),
            "keyserver": self._dsn("key_server", "database", "file:keyserver.db"),
            "mediaapi": self._dsn("media_api", "database", "file:mediaapi.db"),
            "syncapi": self._dsn("sync_api", "database", "file:syncapi.db"),
            "federationapi": self._dsn("federation_api", "database", "file:federationapi.db"),
        }

    def _dsn(self, section: str, key: str, default: str) -> str:
        block = self.section(section).get(key) or {}
        if isinstance(block, dict):
            value = str(block.get("connection_string") or "").strip()
            if value:
                return value
        return default

    @property
    def media_base_path(self) -> Path:
        media = self.section("media_api")
        value = media.get("base_path", "./media_store")
        return resolve_path(str(value), self.workdir)

    @property
    def default_room_version(self) -> str:
        roomserver = self.section("room_server")
        return str(roomserver.get("default_room_version", "10"))

    @property
    def registration_disabled(self) -> bool:
        client = self.section("client_api")
        return bool(client.get("registration_disabled", True))

    @property
    def registration_requires_token(self) -> bool:
        client = self.section("client_api")
        return bool(client.get("registration_requires_token", False))

    @property
    def recaptcha_config(self) -> tuple[str | None, str | None]:
        client = self.section("client_api")
        if not client.get("enable_registration_captcha"):
            return None, None
        public = client.get("recaptcha_public_key") or None
        private = client.get("recaptcha_private_key") or None
        return (str(public) if public else None, str(private) if private else None)

    @property
    def turn_config(self) -> dict[str, Any]:
        client = self.section("client_api")
        turn = client.get("turn") or {}
        if not isinstance(turn, dict):
            return {}
        result: dict[str, Any] = {}
        uris = turn.get("turn_uris")
        if uris:
            result["turn_uris"] = [str(u) for u in uris]
        if turn.get("turn_username"):
            result["turn_username"] = str(turn["turn_username"])
        if turn.get("turn_password"):
            result["turn_password"] = str(turn["turn_password"])
        if turn.get("turn_shared_secret"):
            result["turn_secret"] = str(turn["turn_shared_secret"])
        if turn.get("turn_user_lifetime"):
            result["turn_ttl"] = _duration_to_seconds(
                turn.get("turn_user_lifetime"), 86400
            )
        return result

    @property
    def appservice_files(self) -> list[Path]:
        block = self.section("app_service_api")
        files = block.get("config_files") or []
        if not isinstance(files, list):
            return []
        result = []
        for item in files:
            path = resolve_path(str(item), self.workdir)
            if path.exists():
                result.append(path)
            else:
                self.warnings.append(f"appservice config file not found: {path}")
        return result

    def old_verify_keys(self) -> dict[str, tuple[int, str]]:
        """Return {key_id: (expired_ts_ms, unpadded_b64_public_key)}."""
        entries = self.global_config.get("old_private_keys") or []
        result: dict[str, tuple[int, str]] = {}
        if not isinstance(entries, list):
            return result
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            expired_at = entry.get("expired_at")
            if expired_at is None:
                self.warnings.append("old_private_keys entry without expired_at skipped")
                continue
            key_id = entry.get("key_id")
            public_b64 = entry.get("public_key")
            private_path = entry.get("private_key")
            try:
                if private_path:
                    key_id, seed = read_matrix_key_pem(
                        resolve_path(str(private_path), self.workdir)
                    )
                    public_b64 = _b64_nopad(ed25519_public_from_seed(seed))
                if not key_id:
                    raise ConfigError("old verify key missing key_id")
                if not public_b64:
                    raise ConfigError("old verify key missing public_key/private_key")
                raw_public = _b64_decode_loose(str(public_b64))
                if len(raw_public) != 32:
                    raise ConfigError(
                        f"old verify key {key_id} has invalid public key length {len(raw_public)}"
                    )
                result[str(key_id)] = (int(expired_at), _b64_nopad(raw_public))
            except Exception as exc:
                self.warnings.append(f"failed to parse old verify key {key_id!r}: {exc}")
        return result

    def generate_continuwuity_config(
        self,
        database_path: Path,
        admins: list[str],
    ) -> str:
        lines: list[str] = []
        lines.append("# Generated by dendrite2continuwuity. Review all values before use.")
        lines.append(f"# Source Dendrite config: {self.path}")
        lines.append("")
        lines.append("[global]")
        lines.append("")
        lines.append(f"server_name = {_toml_string(self.server_name)}")
        lines.append(f"database_path = {_toml_string(str(database_path))}")
        lines.append("")
        lines.append(
            "# Migrated account passwords are bcrypt hashes, which continuwuity cannot"
        )
        lines.append(
            "# verify (it uses argon2). Migrated accounts are created as shadow accounts:"
        )
        lines.append(
            "# existing access tokens keep working, and users need an admin password reset"
        )
        lines.append("# (or another login method) to obtain a new password.")
        lines.append("")
        allow_registration = not self.registration_disabled
        lines.append(f"allow_registration = {'true' if allow_registration else 'false'}")
        disable_federation = bool(self.global_config.get("disable_federation", False))
        lines.append(f"allow_federation = {'false' if disable_federation else 'true'}")
        lines.append("allow_encryption = true")
        lines.append("allow_room_creation = true")
        lines.append(f"default_room_version = {_toml_string(self.default_room_version)}")
        if admins:
            lines.append(f"admins_list = {_toml_value(sorted(set(admins)))}")
        else:
            lines.append("admins_list = []")
        if self.registration_requires_token:
            lines.append("# Dendrite required registration tokens. Tokens were migrated to")
            lines.append("# registrationtoken_info; set allow_registration=true so users can")
            lines.append("# register with the migrated token.")

        presence = self.global_config.get("presence") or {}
        if isinstance(presence, dict):
            inbound = bool(presence.get("enable_inbound", False))
            outbound = bool(presence.get("enable_outbound", False))
            lines.append(
                f"allow_local_presence = {'true' if (inbound or outbound) else 'false'}"
            )
            lines.append(f"allow_incoming_presence = {'true' if inbound else 'false'}")
            lines.append(f"allow_outgoing_presence = {'true' if outbound else 'false'}")

        recaptcha_public, recaptcha_private = self.recaptcha_config
        if recaptcha_public:
            lines.append(f"recaptcha_site_key = {_toml_string(recaptcha_public)}")
        if recaptcha_private:
            lines.append(f"recaptcha_private_site_key = {_toml_string(recaptcha_private)}")

        turn = self.turn_config
        for key, value in turn.items():
            lines.append(f"{key} = {_toml_value(value)}")

        media = self.section("media_api")
        max_file_size = int(media.get("max_file_size_bytes") or 0)
        if max_file_size > 20 * 1024 * 1024:
            lines.append(f"max_request_size = {max_file_size + 1024 * 1024}")

        well_known_client = self.global_config.get("well_known_client_name")
        well_known_server = self.global_config.get("well_known_server_name")
        if well_known_client or well_known_server:
            lines.append("")
            lines.append("[global.well_known]")
            if well_known_client:
                lines.append(f"client = {_toml_string(str(well_known_client))}")
            if well_known_server:
                lines.append(f"server = {_toml_string(str(well_known_server))}")

        old_keys = self.old_verify_keys()
        if old_keys:
            lines.append("")
            lines.append("[global.old_verify_keys]")
            for key_id in sorted(old_keys):
                expired_ts, public_b64 = old_keys[key_id]
                lines.append(
                    f'{_toml_string(key_id)} = {{ key = {_toml_string(public_b64)}, '
                    f"expired_ts = {expired_ts} }}"
                )

        if self.section("client_api").get("registration_shared_secret"):
            lines.append("")
            lines.append(
                "# NOTE: client_api.registration_shared_secret has no direct continuwuity"
            )
            lines.append(
                "# equivalent. Use registration tokens or reCAPTCHA for registration."
            )

        return "\n".join(lines) + "\n"
