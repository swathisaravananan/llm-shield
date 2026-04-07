"""In-memory traffic log for the proxy, consumed by the dashboard and reports."""

from __future__ import annotations

import threading
from collections import deque

from proxy.models import TrafficRecord


class TrafficLog:
    """Thread-safe circular buffer of recent traffic records."""

    def __init__(self, max_size: int = 2000) -> None:
        self._records: deque[TrafficRecord] = deque(maxlen=max_size)
        self._lock = threading.Lock()

    def append(self, record: TrafficRecord) -> None:
        with self._lock:
            self._records.append(record)

    def recent(self, n: int = 50) -> list[TrafficRecord]:
        with self._lock:
            items = list(self._records)
        return items[-n:]

    def all(self) -> list[TrafficRecord]:
        with self._lock:
            return list(self._records)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)


# Singleton shared across the application
traffic_log = TrafficLog()
