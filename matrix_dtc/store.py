"""Storage backends for migration output."""

from __future__ import annotations

import base64
import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from .encoding import ALL_MAP_NAMES


class MapStore:
    def put(self, cf: str, key: bytes, value: bytes = b"") -> None:  # pragma: no cover
        raise NotImplementedError

    def get(self, cf: str, key: bytes) -> bytes | None:  # pragma: no cover
        raise NotImplementedError

    def counts(self) -> dict[str, int]:  # pragma: no cover
        raise NotImplementedError

    def iter_items(self, cf: str) -> Iterable[tuple[bytes, bytes]]:  # pragma: no cover
        raise NotImplementedError

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class MemoryStore(MapStore):
    """In-memory store used by --dry-run and the test suite."""

    def __init__(self) -> None:
        self.maps: dict[str, dict[bytes, bytes]] = defaultdict(dict)

    def put(self, cf: str, key: bytes, value: bytes = b"") -> None:
        if cf not in ALL_MAP_NAMES and cf != "global":
            raise KeyError(f"unknown column family {cf!r}")
        self.maps[cf][bytes(key)] = bytes(value)

    def get(self, cf: str, key: bytes) -> bytes | None:
        return self.maps.get(cf, {}).get(bytes(key))

    def counts(self) -> dict[str, int]:
        return {name: len(entries) for name, entries in sorted(self.maps.items())}

    def iter_items(self, cf: str) -> Iterable[tuple[bytes, bytes]]:
        yield from self.maps.get(cf, {}).items()

    def dump_jsonl(self, path: Path) -> None:
        with path.open("w", encoding="utf-8") as fh:
            for cf in sorted(self.maps):
                for key in sorted(self.maps[cf]):
                    value = self.maps[cf][key]
                    fh.write(
                        json.dumps(
                            {
                                "cf": cf,
                                "key": base64.b64encode(key).decode("ascii"),
                                "value": base64.b64encode(value).decode("ascii"),
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    )


class RocksDictStore(MapStore):
    """Write directly to a continuwuity RocksDB directory via rocksdict."""

    def __init__(self, path: str | Path) -> None:
        try:
            from rocksdict import DBCompressionType, Options, Rdict
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError(
                "rocksdict is required to write a real RocksDB database. "
                "Install it with: pip install rocksdict"
            ) from exc

        self._path = Path(path)
        self._path.mkdir(parents=True, exist_ok=True)

        existing: list[str] = []
        list_cf = getattr(Rdict, "list_cf", None)
        if (self._path / "CURRENT").exists() and list_cf is not None:
            existing = list(list_cf(str(self._path)))

        names = sorted(set(existing) | set(ALL_MAP_NAMES) | {"default"})

        def make_options() -> "Options":
            options = Options(raw_mode=True)
            # Continuwuity is built without RocksDB's Snappy support. The
            # rocksdict default would write Snappy-compressed SST files, which
            # makes Continuwuity fail during compaction with
            # "Snappy not supported in this build". Write zstd instead, matching
            # Continuwuity's default rocksdb_compression_algo.
            compression = DBCompressionType.zstd()
            options.set_compression_type(compression)
            try:
                options.set_bottommost_compression_type(compression)
            except AttributeError:
                pass
            return options

        cfs = {name: make_options() for name in names}
        opts = make_options()
        opts.create_if_missing(True)
        opts.create_missing_column_families(True)

        try:
            self._db = Rdict(str(self._path), options=opts, column_families=cfs)
        except TypeError:
            # Older rocksdict builds do not accept the column_families keyword.
            # For a fresh database, create the families explicitly instead.
            self._db = Rdict(str(self._path), options=opts)
            for name in names:
                if name != "default":
                    try:
                        self._db.create_column_family(name, make_options())
                    except Exception:
                        pass
        self._handles = {name: self._db.get_column_family(name) for name in names}

    def put(self, cf: str, key: bytes, value: bytes = b"") -> None:
        if cf not in self._handles:
            raise KeyError(f"unknown column family {cf!r}")
        self._handles[cf][bytes(key)] = bytes(value)

    def get(self, cf: str, key: bytes) -> bytes | None:
        handle = self._handles.get(cf)
        if handle is None:
            return None
        return handle.get(bytes(key))

    def counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for name, handle in self._handles.items():
            try:
                result[name] = len(handle)
            except TypeError:
                result[name] = sum(1 for _ in handle.keys())
        return result

    def iter_items(self, cf: str) -> Iterable[tuple[bytes, bytes]]:
        handle = self._handles.get(cf)
        if handle is None:
            return
        try:
            iterator = handle.items()
        except AttributeError:
            for key in handle.keys():
                yield bytes(key), bytes(handle[key])
            return
        for key, value in iterator:
            yield bytes(key), bytes(value)

    def flush(self) -> None:
        try:
            self._db.flush()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.flush()
            self._handles.clear()
            self._db.close()
        except Exception:
            pass


class JsonlStore(MapStore):
    """Write a base64 JSONL journal for offline inspection or custom importers."""

    def __init__(self, path: str | Path) -> None:
        self._fh = Path(path).open("w", encoding="utf-8")
        self._counts: dict[str, int] = defaultdict(int)
        self._global: dict[bytes, bytes] = {}

    def put(self, cf: str, key: bytes, value: bytes = b"") -> None:
        self._counts[cf] += 1
        if cf == "global":
            self._global[bytes(key)] = bytes(value)
        self._fh.write(
            json.dumps(
                {
                    "cf": cf,
                    "key": base64.b64encode(bytes(key)).decode("ascii"),
                    "value": base64.b64encode(bytes(value)).decode("ascii"),
                },
                separators=(",", ":"),
            )
            + "\n"
        )

    def get(self, cf: str, key: bytes) -> bytes | None:
        if cf == "global":
            return self._global.get(bytes(key))
        return None

    def counts(self) -> dict[str, int]:
        return dict(self._counts)

    def iter_items(self, cf: str) -> Iterable[tuple[bytes, bytes]]:
        return iter(())

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self._fh.flush()
        self._fh.close()


def iter_maps(store: MapStore, cf: str) -> Iterable[tuple[bytes, bytes]]:
    return store.iter_items(cf)
