"""Virtual monitoring / intrusion-detection endpoints.

Each endpoint is a single-server FIFO queue with a finite buffer.  A flow sent to an
endpoint waits for the work already queued, is analysed (service time = cost / rate),
and is *dropped* if the buffer is full.  This is a deliberately simple but faithful
model of an analysis node that can be overloaded.
"""
from __future__ import annotations

from collections import defaultdict, deque


class Endpoint:
    def __init__(self, id: str, kind: str, rate: float, queue_limit: int, bucket_s: float = 2.0):
        self.id = id
        self.kind = kind              # "ids" | "web" | "dns"
        self.rate = float(rate)       # cost units analysed per second
        self.queue_limit = int(queue_limit)
        self.bucket_s = float(bucket_s)
        self.reset()

    def reset(self) -> None:
        self.inflight: deque[float] = deque()      # completion times of flows in the system
        self.busy_until = 0.0
        self.processed = 0
        self.dropped = 0
        self.service_time = 0.0
        self.busy_by_bucket: dict[int, float] = defaultdict(float)

    # ------------------------------------------------------------------ state
    def prune(self, t: float) -> None:
        while self.inflight and self.inflight[0] <= t:
            self.inflight.popleft()

    def queue_len(self, t: float) -> int:
        self.prune(t)
        return len(self.inflight)

    def load(self, t: float) -> float:
        """Queue occupancy in [0, 1] - the load signal the steering policy reacts to."""
        return self.queue_len(t) / self.queue_limit

    def busy_fraction(self, bucket: int) -> float:
        return min(1.0, self.busy_by_bucket.get(bucket, 0.0) / self.bucket_s)

    # ------------------------------------------------------------------ work
    def admit(self, t: float, cost: float):
        """Try to enqueue a flow at time ``t``.  Returns ``(start, finish)`` or ``None`` if dropped."""
        self.prune(t)
        if len(self.inflight) >= self.queue_limit:
            self.dropped += 1
            return None
        service = cost / self.rate
        start = max(t, self.busy_until)
        finish = start + service
        self.busy_until = finish
        self.inflight.append(finish)
        self.processed += 1
        self.service_time += service
        self._add_busy(start, finish)
        return start, finish

    def _add_busy(self, start: float, finish: float) -> None:
        bs = self.bucket_s
        b0, b1 = int(start // bs), int(finish // bs)
        if b0 == b1:
            self.busy_by_bucket[b0] += finish - start
            return
        self.busy_by_bucket[b0] += (b0 + 1) * bs - start
        for b in range(b0 + 1, b1):
            self.busy_by_bucket[b] += bs
        self.busy_by_bucket[b1] += finish - b1 * bs

    def snapshot(self, t: float) -> dict:
        return {
            "id": self.id, "kind": self.kind, "rate": self.rate,
            "load": round(self.load(t), 4), "queue": len(self.inflight),
            "queue_limit": self.queue_limit,
            "processed": self.processed, "dropped": self.dropped,
        }
