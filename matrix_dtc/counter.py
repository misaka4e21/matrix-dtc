"""Global monotonically increasing ID allocator.

Continuwuity allocates short room IDs, short event IDs, short state keys,
short state hashes, PDU counts, alias IDs and several other counters from one
shared u64 stored at global["c"].
"""

from __future__ import annotations


class Counter:
    def __init__(self, start: int = 0) -> None:
        self._value = int(start)
        self.start = int(start)

    def next(self) -> int:
        self._value += 1
        if self._value > 0xFFFFFFFFFFFFFFFF:
            raise OverflowError("continuwuity global counter overflow")
        return self._value

    @property
    def value(self) -> int:
        return self._value

    def __int__(self) -> int:
        return self._value
