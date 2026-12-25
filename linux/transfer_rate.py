"""Estimate only incoming payload time from monotonic byte-count observations."""

_NS = 1_000_000_000
_MIN_SAMPLE = _NS
_STALE = 2 * _NS


class TransferRate:
    def __init__(self):
        self.reset()

    def reset(self):
        self._total = None
        self._previous = 0
        self._observed = None
        self._advanced = None
        self._base_time = None
        self._base_bytes = 0
        self._rate = 0

    def observe(self, now, done, total):
        """Accept a sample timestamp in monotonic nanoseconds, not wall time."""
        if not 0 <= done < total:
            self.reset()
            return None
        if (total != self._total or self._observed is None
                or done < self._previous or now < self._observed
                or now - self._advanced >= _STALE):
            self._total = total
            self._previous = self._base_bytes = done
            self._advanced = self._observed = self._base_time = now
            self._rate = 0
            return None
        if done > self._previous:
            self._advanced = now
            elapsed = now - self._base_time
            if elapsed >= _MIN_SAMPLE:
                sample = (done - self._base_bytes) * _NS // elapsed
                self._rate = (3 * self._rate + 2 * sample) // 5 if self._rate else sample
                self._base_bytes, self._base_time = done, now
        self._observed, self._previous = now, done
        return self.estimate(now)

    def estimate(self, now):
        """Read without sampling; timers can hide stale estimates without new bytes."""
        if not self._rate or now < self._observed or now - self._advanced >= _STALE:
            return None
        remaining = self._total - self._previous
        return self._rate, (remaining + self._rate - 1) // self._rate
