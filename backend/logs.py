from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Deque, Iterator


@dataclass
class LogRecord:
    ts: float
    src_ip: str
    method: str
    path: str
    status: int
    user_agent: str
    query: str
    body_preview: str
    latency_ms: float
    label: str = "benign"
    run_id: str | None = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict:
        return asdict(self)


class LogBuffer:
    def __init__(self, maxlen: int = 2000) -> None:
        self._buf: Deque[LogRecord] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._subscribers: list[threading.Event] = []

    def append(self, record: LogRecord) -> None:
        with self._lock:
            self._buf.append(record)
            for ev in self._subscribers:
                ev.set()

    def since(self, after_id: str | None = None) -> list[LogRecord]:
        with self._lock:
            if after_id is None:
                return list(self._buf)
            records = list(self._buf)
        for i, r in enumerate(records):
            if r.id == after_id:
                return records[i + 1 :]
        return records

    def by_run(self, run_id: str) -> list[LogRecord]:
        with self._lock:
            return [r for r in self._buf if r.run_id == run_id]

    def clear(self) -> None:
        with self._lock:
            self._buf.clear()


log_buffer = LogBuffer()


def now_ts() -> float:
    return time.time()
